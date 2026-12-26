use super::*;
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    sync::{Mutex, OnceLock},
};

pub(super) const WINDOW: usize = BLOCK * 8;

#[derive(serde::Deserialize, Debug)]
pub(in crate::terminal::services) struct Checkpoint {
    id: String,
    pub(super) offset: u64,
    pub(super) resume: bool,
    #[serde(default)]
    digest: String,
    #[serde(default)]
    samples: String,
    #[serde(default)]
    pub(super) modified: Option<u32>,
}

impl Checkpoint {
    pub(super) fn validate(&self, r: &Request) -> Result<()> {
        ensure!(
            self.id.len() == 32 && self.id.bytes().all(|b| b.is_ascii_hexdigit()),
            "断点标识无效"
        );
        ensure!(
            self.offset <= r.size && (self.offset == r.size || self.offset % WINDOW as u64 == 0),
            "断点偏移无效"
        );
        ensure!(self.resume || self.offset == 0, "首次传输必须从头开始");
        if self.offset > 0 {
            ensure!(
                self.digest.len() == 64 && self.digest.bytes().all(|b| b.is_ascii_hexdigit()),
                "缺少有效的断点校验信息"
            );
        }
        Ok(())
    }
    fn scope(&self, r: &Request) -> String {
        let fields = (
            &self.id,
            &r.host,
            r.port,
            &r.username,
            &r.jump,
            &r.path,
            r.size,
            if r.action == "discard" {
                "upload"
            } else {
                r.action.as_str()
            },
        );
        crate::crypto::sha256_hex(&serde_json::to_vec(&fields).expect("string tuple"))
    }
    pub(super) fn stage(&self, r: &Request) -> String {
        format!(
            "{}/.keydeck-{}.part",
            r.path.rsplit_once('/').map_or("", |p| p.0),
            self.scope(r)
        )
    }
}

static ACTIVE: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
pub(in crate::terminal::services) struct Guard(String);
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(Ok(mut set)) = ACTIVE.get().map(|m| m.lock()) {
            set.remove(&self.0);
        }
    }
}
pub(in crate::terminal::services) fn claim(r: &Request) -> Result<Option<Guard>> {
    let Some(checkpoint) = &r.checkpoint else {
        return Ok(None);
    };
    checkpoint.validate(r)?;
    let scope = checkpoint.scope(r);
    let mut set = ACTIVE
        .get_or_init(Default::default)
        .lock()
        .map_err(|_| anyhow!("传输任务锁不可用"))?;
    ensure!(set.insert(scope.clone()), "此断点正在使用，请稍后再试");
    Ok(Some(Guard(scope)))
}

impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Client<R, W> {
    pub(super) async fn range(&mut self, h: &[u8], mut from: u64, until: u64) -> Result<Vec<u8>> {
        ensure!(
            until >= from && until - from <= WINDOW as u64,
            "文件块范围无效"
        );
        let mut out = Vec::new();
        while from < until {
            let block = timeout(Duration::from_secs(30), self.read_window(h, from, until))
                .await
                .context("等待远程文件数据超时")??;
            ensure!(!block.is_empty(), "文件提前结束");
            from += block.len() as u64;
            if out.is_empty() {
                out = block;
            } else {
                out.extend_from_slice(&block);
            }
        }
        Ok(out)
    }

    pub(super) async fn verify(
        &mut self,
        ws: &mut impl Channel,
        handle: &[u8],
        cp: &Checkpoint,
        sample: bool,
    ) -> Result<()> {
        let end = cp.offset;
        if end == 0 {
            return Ok(());
        }
        if sample && end > 3 * BLOCK as u64 {
            let mut hash = Sha256::new();
            let n = BLOCK as u64;
            for pos in [0, (end - n) / 2, end - n] {
                hash.update(self.range(handle, pos, pos + n).await?);
            }
            ensure!(
                hex::encode(hash.finalize()) == cp.samples,
                "远程文件抽样校验不一致，已停止续传"
            );
            return Ok(());
        }
        let mut chain = [0u8; 32];
        let mut pos = 0;
        let mut last = std::time::Instant::now();
        while pos < end {
            let next = (pos + WINDOW as u64).min(end);
            let data = self.range(handle, pos, next).await?;
            chain = Sha256::new()
                .chain_update(chain)
                .chain_update(data)
                .finalize()
                .into();
            pos = next;
            if last.elapsed() >= Duration::from_secs(2) {
                frame(ws, json!({"type":"checking","bytes":pos})).await?;
                last = std::time::Instant::now();
            }
        }
        ensure!(
            hex::encode(chain) == cp.digest,
            "断点内容校验失败，请核对原文件，禁止拼接不同版本"
        );
        Ok(())
    }

    pub(super) async fn existing(&mut self, path: &str) -> Result<Option<Attr>> {
        let mut p = self.query(LSTAT, &string(path)).await?;
        if p.kind == STATUS {
            if p.status()? == 2 {
                return Ok(None);
            }
            bail!("无法确认远程文件状态，请检查权限");
        }
        let attr = p.expect(ATTRS)?.attrs()?;
        ensure!(
            attr.kind() == "file",
            "断点必须指向普通文件，不接受符号链接"
        );
        Ok(Some(attr))
    }

    pub(super) async fn reopen(
        &mut self,
        ws: &mut impl Channel,
        tmp: &str,
        r: &Request,
        cp: &Checkpoint,
        attr: Attr,
    ) -> Result<Vec<u8>> {
        let size = attr.size.context("无法读取断点大小")?;
        ensure!(
            size >= cp.offset && size <= r.size && size <= cp.offset + WINDOW as u64,
            "远程临时文件大小与已确认进度不符，已停止续传"
        );
        let mut params = string(tmp);
        params.extend_from_slice(&3u32.to_be_bytes());
        params.extend_from_slice(&0u32.to_be_bytes());
        let handle = string(self.query(OPEN, &params).await?.expect(HANDLE)?.bytes()?);
        ensure!(
            self.stat(&handle).await? == attr,
            "临时文件在打开时发生变化"
        );
        self.verify(ws, &handle, cp, false).await?;
        ensure!(
            self.stat(&handle).await? == attr,
            "临时文件在校验时发生变化"
        );
        Ok(handle)
    }
}
