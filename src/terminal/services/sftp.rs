use super::*;
mod recovery;
use anyhow::{bail, Context};
use recovery::WINDOW;
pub(super) use recovery::{claim, Checkpoint};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

pub(super) trait Channel {
    fn post(&mut self, msg: Message) -> impl std::future::Future<Output = Result<()>> + Send;
    fn pull(&mut self) -> impl std::future::Future<Output = Result<Message>> + Send;
}

impl Channel for WebSocket {
    async fn post(&mut self, msg: Message) -> Result<()> {
        timeout(Duration::from_secs(30), self.send(msg)).await??;
        Ok(())
    }
    async fn pull(&mut self) -> Result<Message> {
        timeout(Duration::from_secs(600), self.recv())
            .await
            .context("暂停超过 10 分钟，传输已结束")?
            .context("传输通道已断开")?
            .map_err(Into::into)
    }
}

async fn frame(ws: &mut impl Channel, value: serde_json::Value) -> Result<()> {
    ws.post(Message::Text(value.to_string())).await
}

const BLOCK: usize = 32768;
const MAX_FILE: u64 = 1 << 40;
const MAX_PACKET: usize = 1024 * 1024;
const INIT: u8 = 1;
const VERSION: u8 = 2;
const OPEN: u8 = 3;
const CLOSE: u8 = 4;
const READ: u8 = 5;
const WRITE: u8 = 6;
const LSTAT: u8 = 7;
const FSTAT: u8 = 8;
const OPENDIR: u8 = 11;
const READDIR: u8 = 12;
const REMOVE: u8 = 13;
const MKDIR: u8 = 14;
const RMDIR: u8 = 15;
const REALPATH: u8 = 16;
const RENAME: u8 = 18;
const STATUS: u8 = 101;
const HANDLE: u8 = 102;
const DATA: u8 = 103;
const NAME: u8 = 104;
const ATTRS: u8 = 105;

fn leaf(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && !name.contains(['\\', '/'])
        && !name.chars().any(char::is_control)
}
pub(super) fn validate(r: &Request) -> Result<()> {
    ensure!(
        matches!(
            r.action.as_str(),
            "list" | "upload" | "download" | "discard" | "mkdir" | "rename" | "remove"
        ),
        "未知 SFTP 操作"
    );
    ensure!(
        !r.path.is_empty() && r.path.len() <= 4096 && !r.path.chars().any(char::is_control),
        "目录或文件路径无效"
    );
    if r.action == "discard" {
        ensure!(
            r.checkpoint.as_ref().is_some_and(|c| c.resume),
            "清理需要已有的上传断点"
        );
    }
    let path_mutation = matches!(r.action.as_str(), "mkdir" | "rename" | "remove");
    if r.action != "list" && !path_mutation {
        ensure!(
            r.path.starts_with('/') && leaf(r.path.rsplit('/').next().unwrap_or("")),
            "请选择有效的远程文件"
        );
        ensure!(r.size <= MAX_FILE, "文件大小超过单文件限制 1 TiB");
    }
    if path_mutation {
        ensure!(safe_absolute(&r.path), "请选择有效的远程路径");
        if r.action == "mkdir" {
            ensure!(
                leaf(r.path.rsplit('/').next().unwrap_or("")),
                "文件夹名称不能包含斜杠或控制字符"
            );
        }
        if r.action == "rename" {
            ensure!(
                leaf(r.path.rsplit('/').next().unwrap_or("")),
                "请选择有效的远程文件"
            );
            ensure!(
                safe_absolute(&r.target),
                "请填写新的名称（不能包含斜杠、.. 或控制字符）"
            );
            ensure!(
                leaf(r.target.rsplit('/').next().unwrap_or("")),
                "新名称不能包含斜杠或控制字符"
            );
            ensure!(
                parent_path(&r.target) == parent_path(&r.path),
                "仅支持在当前目录内重命名"
            );
            ensure!(r.target != r.path, "新名称与原名称相同");
        }
        return Ok(());
    }
    Ok(())
}

fn parent_path(path: &str) -> &str {
    path.rsplit_once('/').map(|(parent, _)| parent).unwrap_or("/")
}

fn safe_absolute(path: &str) -> bool {
    path.starts_with('/')
        && path.len() > 1
        && path.len() <= 4096
        && !path.chars().any(char::is_control)
        && path[1..]
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn string(data: impl AsRef<[u8]>) -> Vec<u8> {
    let bytes = data.as_ref();
    let mut b = (bytes.len() as u32).to_be_bytes().to_vec();
    b.extend_from_slice(bytes);
    b
}
struct Packet {
    kind: u8,
    data: Vec<u8>,
    at: usize,
}
#[derive(Default, PartialEq, Debug)]
struct Attr {
    size: Option<u64>,
    mode: Option<u32>,
    modified: Option<u32>,
}
impl Attr {
    fn kind(&self) -> &'static str {
        match self.mode.map(|mode| mode & 0o170000) {
            Some(0o040000) => "dir",
            Some(0o100000) => "file",
            Some(0o120000) => "link",
            _ => "other",
        }
    }
}
impl Packet {
    fn take(&mut self, n: usize) -> Result<&[u8]> {
        ensure!(n <= self.data.len() - self.at, "SFTP 响应不完整");
        self.at += n;
        Ok(&self.data[self.at - n..self.at])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into()?))
    }
    fn bytes(&mut self) -> Result<&[u8]> {
        let len = self.u32()?;
        self.take(len as usize)
    }
    fn text(&mut self) -> Result<String> {
        Ok(std::str::from_utf8(self.bytes()?)
            .context("远程文件名不是 UTF-8")?
            .into())
    }
    fn attrs(&mut self) -> Result<Attr> {
        let flags = self.u32()?;
        ensure!(flags & !0x8000000f == 0, "未知 SFTP 属性");
        let mut a = Attr::default();
        if flags & 1 != 0 {
            a.size = Some(u64::from_be_bytes(self.take(8)?.try_into()?));
        }
        if flags & 2 != 0 {
            self.take(8)?;
        }
        if flags & 4 != 0 {
            a.mode = Some(self.u32()?);
        }
        if flags & 8 != 0 {
            self.take(4)?;
            a.modified = Some(self.u32()?);
        }
        if flags & 0x80000000 != 0 {
            let count = self.u32()?;
            ensure!(count <= 1024, "扩展属性过多");
            for _ in 0..count {
                self.bytes()?;
                self.bytes()?;
            }
        }
        Ok(a)
    }
    fn status(&mut self) -> Result<u32> {
        ensure!(self.kind == STATUS, "未收到 SFTP 状态");
        self.u32()
    }
    fn expect(mut self, kind: u8) -> Result<Self> {
        if self.kind == STATUS {
            match self.status()? {
                0 if kind == STATUS => return Ok(self),
                1 => bail!("远程文件提前结束"),
                2 => bail!("路径不存在，请刷新目录"),
                3 => bail!("远程权限不足，请核对账号和目录权限"),
                4 => bail!("服务器拒绝操作，请检查重名文件、磁盘空间或权限"),
                8 => bail!("服务器不支持此 SFTP 操作"),
                code => bail!("SFTP 返回状态码 {code}"),
            }
        }
        ensure!(self.kind == kind, "SFTP 响应类型不匹配");
        Ok(self)
    }
}
struct Client<R, W> {
    reader: R,
    writer: W,
    id: u32,
}
impl<R: AsyncRead + Unpin, W: AsyncWrite + Unpin> Client<R, W> {
    async fn send(&mut self, kind: u8, data: &[u8]) -> Result<u32> {
        self.id = self.id.checked_add(1).context("请求过多")?;
        let mut packet = Vec::with_capacity(data.len() + 9);
        packet.extend_from_slice(&((data.len() + 5) as u32).to_be_bytes());
        packet.push(kind);
        let number = if kind == INIT { 3 } else { self.id };
        packet.extend_from_slice(&number.to_be_bytes());
        packet.extend_from_slice(data);
        self.writer.write_all(&packet).await?;
        self.writer.flush().await?;
        Ok(self.id)
    }
    async fn receive(&mut self) -> Result<(u32, Packet)> {
        let len =
            self.reader
                .read_u32()
                .await
                .context("SFTP 通道已关闭，请确认主机已受信任且已启用 SFTP")? as usize;
        ensure!((5..=MAX_PACKET).contains(&len), "SFTP 数据包长度无效");
        let mut data = vec![0; len];
        self.reader.read_exact(&mut data).await?;
        let mut p = Packet {
            kind: data[0],
            data,
            at: 1,
        };
        Ok((p.u32()?, p))
    }
    async fn query(&mut self, kind: u8, data: &[u8]) -> Result<Packet> {
        timeout(Duration::from_secs(30), async {
            let id = self.send(kind, data).await?;
            let (reply, p) = self.receive().await?;
            if kind == INIT {
                ensure!(p.kind == VERSION && reply == 3, "服务器未协商 SFTP v3");
            } else {
                ensure!(reply == id, "SFTP 请求编号不匹配");
            }
            Ok(p)
        })
        .await
        .context("等待 SFTP 响应超时")?
    }
    async fn list(&mut self, path: &str) -> Result<serde_json::Value> {
        let mut name = self.query(REALPATH, &string(path)).await?.expect(NAME)?;
        ensure!(name.u32()? == 1, "无法确定远程目录");
        let path = name.text()?;
        ensure!(
            path.starts_with('/') && !path.chars().any(char::is_control),
            "服务器未返回绝对路径"
        );
        let handle = string(
            self.query(OPENDIR, &string(&path))
                .await?
                .expect(HANDLE)?
                .bytes()?,
        );
        let mut entries = Vec::new();
        let mut name_bytes = 0usize;
        let mut omitted = 0usize;
        let mut total = 0usize;
        loop {
            let mut response = self.query(READDIR, &handle).await?;
            if response.kind == STATUS {
                if response.status()? == 1 {
                    break;
                }
                bail!("服务器无法继续读取此目录");
            }
            let mut response = response.expect(NAME)?;
            let count = response.u32()? as usize;
            total += count;
            ensure!(
                count > 0 && total <= 20002,
                "目录为空响应或超过两万项，请直接输入子目录路径"
            );
            for _ in 0..count {
                let name = response.bytes()?.to_owned();
                name_bytes += name.len();
                ensure!(
                    name_bytes <= 8 * 1024 * 1024,
                    "目录名称数据过大，请直接输入子目录路径"
                );
                response.bytes()?;
                let a = response.attrs()?;
                let Ok(name) = String::from_utf8(name) else {
                    omitted += 1;
                    continue;
                };
                if name == "." || name == ".." {
                    continue;
                }
                if !leaf(&name) || name.len() > 512 {
                    omitted += 1;
                    continue;
                }
                entries
                    .push(json!({"name":name,"kind":a.kind(),"size":a.size,"modified":a.modified}));
            }
        }
        self.close(&handle).await?;
        Ok(json!({"type":"directory","path":path,"entries":entries,"omitted":omitted}))
    }
    async fn close(&mut self, handle: &[u8]) -> Result<()> {
        self.query(CLOSE, handle).await?.expect(STATUS)?;
        Ok(())
    }
    async fn stat(&mut self, handle: &[u8]) -> Result<Attr> {
        self.query(FSTAT, handle).await?.expect(ATTRS)?.attrs()
    }
    async fn open(&mut self, path: &str, upload: bool) -> Result<Vec<u8>> {
        let mut params = string(path);
        let flags: u32 = if upload { 2 | 8 | 32 } else { 1 };
        params.extend_from_slice(&flags.to_be_bytes());
        if upload {
            params.extend_from_slice(&4u32.to_be_bytes());
            params.extend_from_slice(&0o600u32.to_be_bytes());
        } else {
            params.extend_from_slice(&0u32.to_be_bytes());
        }
        Ok(string(
            self.query(OPEN, &params).await?.expect(HANDLE)?.bytes()?,
        ))
    }
    async fn read_window(&mut self, handle: &[u8], mut start: u64, end: u64) -> Result<Vec<u8>> {
        let capacity = (end - start).min(WINDOW as u64) as usize;
        let mut combined = vec![0; capacity];
        let mut valid = capacity;
        let mut pending = Vec::with_capacity(8);
        for index in 0..8 {
            if start >= end {
                break;
            }
            let len = (end - start).min(BLOCK as u64) as usize;
            let mut params = handle.to_vec();
            params.extend_from_slice(&start.to_be_bytes());
            params.extend_from_slice(&(len as u32).to_be_bytes());
            let id = self.send(READ, &params).await?;
            pending.push((id, index * BLOCK, len));
            start += len as u64;
        }
        while !pending.is_empty() {
            let (id, p) = self.receive().await?;
            let index = pending
                .iter()
                .position(|entry| entry.0 == id)
                .context("下载响应编号无效")?;
            let (_, offset, n) = pending.swap_remove(index);
            let mut packet = p.expect(DATA)?;
            let data = packet.bytes()?;
            ensure!(!data.is_empty() && data.len() <= n, "文件长度与预期不一致");
            combined[offset..offset + data.len()].copy_from_slice(data);
            if data.len() < n {
                valid = valid.min(offset + data.len());
            }
        }
        combined.truncate(valid);
        Ok(combined)
    }
    async fn discard(&mut self, ws: &mut impl Channel, r: &Request) -> Result<()> {
        let cp = r.checkpoint.as_ref().context("没有可清理的断点")?;
        let tmp = cp.stage(r);
        if let Some(attr) = self.existing(&tmp).await? {
            let handle = self.reopen(ws, &tmp, r, cp, attr).await?;
            self.close(&handle).await?;
            self.query(REMOVE, &string(&tmp)).await?.expect(STATUS)?;
        }
        Ok(())
    }
    async fn mkdir(&mut self, path: &str) -> Result<()> {
        let mut params = string(path);
        params.extend_from_slice(&0u32.to_be_bytes());
        self.absent(path).await?;
        self.query(MKDIR, &params).await?.expect(STATUS)?;
        Ok(())
    }
    async fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        self.absent(to).await?;
        let mut params = string(from);
        params.extend_from_slice(&string(to));
        self.query(RENAME, &params).await?.expect(STATUS)?;
        Ok(())
    }
    async fn remove(&mut self, path: &str) -> Result<()> {
        let attr = self
            .query(LSTAT, &string(path))
            .await?
            .expect(ATTRS)?
            .attrs()?;
        let kind = attr.kind();
        ensure!(
            matches!(kind, "file" | "link" | "dir"),
            "仅支持删除普通文件、符号链接或文件夹"
        );
        let op = if kind == "dir" { RMDIR } else { REMOVE };
        self.query(op, &string(path)).await?.expect(STATUS)?;
        Ok(())
    }
    async fn download(&mut self, ws: &mut impl Channel, r: &Request) -> Result<()> {
        let info = self
            .query(LSTAT, &string(&r.path))
            .await?
            .expect(ATTRS)?
            .attrs()?;
        ensure!(
            info.kind() == "file",
            "仅能下载普通文件，请勿选择链接或设备"
        );
        let handle = self.open(&r.path, false).await?;
        let before = self.stat(&handle).await?;
        ensure!(
            before.kind() == "file" && before.size == Some(r.size),
            "文件已变化，请刷新目录"
        );
        let mut offset = 0;
        if let Some(cp) = &r.checkpoint {
            if cp.modified.is_some() {
                ensure!(
                    before.modified == cp.modified,
                    "远程文件修改时间已变化，请刷新目录后重新下载"
                );
            }
            self.verify(ws, &handle, cp, cp.modified.is_some()).await?;
            offset = cp.offset;
        }
        frame(
            ws,
            json!({"type":"ready","size":r.size,"offset":offset,"modified":before.modified}),
        )
        .await?;
        while offset < r.size {
            ensure!(
                matches!(ws.pull().await?,Message::Text(s) if s=="next"),
                "下载已取消"
            );
            let bytes = self
                .range(&handle, offset, (offset + WINDOW as u64).min(r.size))
                .await?;
            offset += bytes.len() as u64;
            ws.post(Message::Binary(bytes)).await?;
        }
        ensure!(
            before == self.stat(&handle).await?,
            "传输期间文件发生变化，已中止保存"
        );
        self.close(&handle).await
    }
    async fn absent(&mut self, path: &str) -> Result<()> {
        let mut p = self.query(LSTAT, &string(path)).await?;
        ensure!(
            p.kind == STATUS && p.status()? == 2,
            "目标已存在或无法确认是否重名，已停止写入"
        );
        Ok(())
    }
    /// 查询远端路径（不限制类型），仅把“明确不存在”视为 None。
    async fn existing_any(&mut self, path: &str) -> Result<Option<Attr>> {
        let mut p = self.query(LSTAT, &string(path)).await?;
        if p.kind == STATUS {
            if p.status()? == 2 {
                return Ok(None);
            }
            bail!("无法确认远程文件状态，请检查权限");
        }
        Ok(Some(p.expect(ATTRS)?.attrs()?))
    }
    fn overwrite_target_ok(attr: &Attr) -> Result<()> {
        match attr.kind() {
            "file" => Ok(()),
            "dir" => bail!("目标位置存在同名文件夹，无法覆盖"),
            "link" => bail!("目标位置是符号链接，已停止覆盖"),
            _ => bail!("目标位置存在无法覆盖的特殊文件"),
        }
    }
    async fn upload(&mut self, ws: &mut impl Channel, r: &Request) -> Result<()> {
        let dir = r.path.rsplit_once('/').context("目录无效")?.0;
        let tmp = r
            .checkpoint
            .as_ref()
            .map(|c| c.stage(r))
            .unwrap_or_else(|| format!("{dir}/.keydeck-{}.part", crate::crypto::random_token(16)));
        let mut offset = 0;
        let handle = if let Some(cp) = r.checkpoint.as_ref().filter(|cp| cp.resume) {
            offset = cp.offset;
            if let Some(final_file) = self.existing(&r.path).await? {
                ensure!(
                    offset == r.size
                        && offset > 0
                        && final_file.size == Some(r.size)
                        && self.existing(&tmp).await?.is_none(),
                    "目标已存在，无法确认提交结果。已停止写入"
                );
                let h = self.open(&r.path, false).await?;
                self.verify(ws, &h, cp, false).await?;
                ensure!(self.stat(&h).await? == final_file, "最终文件在校验期间变化");
                self.close(&h).await?;
                frame(ws, json!({"type":"published","size":r.size})).await?;
                return Ok(());
            }
            match self.existing(&tmp).await? {
                Some(meta) => self.reopen(ws, &tmp, r, cp, meta).await?,
                None if offset == 0 => self.open(&tmp, true).await?,
                None => bail!("远程断点已不存在，请从头上传"),
            }
        } else {
            if !r.overwrite {
                self.absent(&r.path).await?;
            } else if let Some(existing) = self.existing_any(&r.path).await? {
                Self::overwrite_target_ok(&existing)?;
            }
            self.open(&tmp, true).await?
        };
        let mut cancelled = false;
        let mut closed = false;
        let result: Result<()> = async {
            frame(
                ws,
                json!({"type":"ready","size":r.size,"offset":offset,"stage":tmp}),
            )
            .await?;
            while offset < r.size {
                let msg = ws.pull().await?;
                cancelled = matches!(&msg,Message::Text(s) if s=="cancel");
                let Message::Binary(bytes) = msg else {
                    bail!("上传已取消")
                };
                ensure!(
                    !bytes.is_empty()
                        && bytes.len() <= 8 * BLOCK
                        && offset + bytes.len() as u64 <= r.size,
                    "上传数据长度不匹配"
                );
                timeout(Duration::from_secs(30), async {
                    let mut ids = Vec::new();
                    for block in bytes.chunks(BLOCK) {
                        let mut params = handle.clone();
                        params.extend_from_slice(&offset.to_be_bytes());
                        params.extend_from_slice(&string(block));
                        ids.push(self.send(WRITE, &params).await?);
                        offset += block.len() as u64;
                    }
                    let mut failed = None;
                    while !ids.is_empty() {
                        let (id, p) = self.receive().await?;
                        let i = ids
                            .iter()
                            .position(|x| *x == id)
                            .context("SFTP 写入编号异常")?;
                        ids.swap_remove(i);
                        if let Err(e) = p.expect(STATUS) {
                            failed = Some(e);
                        }
                    }
                    if let Some(e) = failed {
                        bail!(e);
                    }
                    Ok::<_, anyhow::Error>(())
                })
                .await
                .context("等待远程写入超时")??;
                frame(ws, json!({"type":"progress","bytes":offset})).await?;
            }
            ensure!(
                self.stat(&handle).await?.size == Some(r.size),
                "远程文件大小校验失败"
            );
            self.close(&handle).await?;
            closed = true;
            if !r.overwrite {
                self.absent(&r.path).await?;
            }
            let msg = ws.pull().await?;
            cancelled = matches!(&msg,Message::Text(s) if s=="cancel");
            ensure!(matches!(msg,Message::Text(s) if s=="commit"), "上传未完成");
            if r.overwrite {
                if let Some(existing) = self.existing_any(&r.path).await? {
                    Self::overwrite_target_ok(&existing)?;
                    self.query(REMOVE, &string(&r.path)).await?.expect(STATUS)?;
                }
            }
            let mut rename = string(&tmp);
            rename.extend_from_slice(&string(&r.path));
            self.query(RENAME, &rename).await?.expect(STATUS)?;
            Ok(())
        }
        .await;
        if let Err(e) = result {
            if r.checkpoint.is_some() && !cancelled {
                return Err(e);
            }
            let cleanup = timeout(Duration::from_secs(5), async {
                if !closed {
                    let _ = self.close(&handle).await;
                }
                self.query(REMOVE, &string(&tmp)).await?.expect(STATUS)
            })
            .await;
            if !matches!(cleanup, Ok(Ok(_))) {
                bail!("{e}。请检查远程目标和临时文件 {tmp}");
            }
            return Err(e);
        }
        Ok(())
    }
}

pub(super) async fn run(
    ws: &mut impl Channel,
    r: &Request,
    reader: impl AsyncRead + Unpin,
    writer: impl AsyncWrite + Unpin,
) -> Result<()> {
    let mut client = Client {
        reader,
        writer,
        id: 0,
    };
    client.query(INIT, &[]).await?;
    match r.action.as_str() {
        "list" => {
            let path = if r.path == "~" || r.path == "~/" {
                "."
            } else {
                r.path
                    .strip_prefix("~/")
                    .filter(|p| !p.is_empty())
                    .unwrap_or(&r.path)
            };
            let result = client.list(path).await?;
            frame(ws, result).await
        }
        "download" => client.download(ws, r).await,
        "upload" => client.upload(ws, r).await,
        "discard" => client.discard(ws, r).await,
        "mkdir" => client.mkdir(&r.path).await,
        "rename" => client.rename(&r.path, &r.target).await,
        "remove" => client.remove(&r.path).await,
        _ => bail!("操作不支持"),
    }
}

#[cfg(test)]
mod tests;
