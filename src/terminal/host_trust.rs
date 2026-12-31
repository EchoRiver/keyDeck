use crate::crypto::random_token;
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use serde::Serialize;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub(super) const REVIEW_TIMEOUT: Duration = Duration::from_secs(90);

#[derive(Debug, Serialize, PartialEq)]
pub(super) struct HostPrompt {
    host: String,
    algorithm: String,
    fingerprint: String,
    other_keys: bool,
}

impl HostPrompt {
    pub(super) fn parse(prompt: &str) -> Option<Self> {
        let prompt = prompt.trim();
        let mut lines = prompt.lines();
        let first = lines.next()?.strip_prefix("The authenticity of host '")?;
        let (host, suffix) = first.split_once("' can't be established")?;
        let host = host
            .strip_suffix(" (<no hostip for proxy command>)")
            .unwrap_or(host);
        let other_keys = match suffix {
            "." => false,
            "" | ","
                if lines.next()?
                    == "but keys of different type are already known for this host." =>
            {
                true
            }
            ", but keys of different type are already known for this host." => true,
            _ => return None,
        };
        if host.is_empty()
            || host.len() > 512
            || !host
                .chars()
                .all(|c| c.is_alphanumeric() || ".-_:()[] %".contains(c))
            || !prompt
                .ends_with("Are you sure you want to continue connecting (yes/no/[fingerprint])?")
        {
            return None;
        }
        let line = lines.find(|l| l.contains(" key fingerprint is"))?;
        let (algorithm, value) = line.split_once(" key fingerprint is")?;
        if algorithm.is_empty()
            || algorithm.len() > 40
            || !algorithm
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return None;
        }
        let fingerprint = value.trim_start_matches(':').trim().trim_end_matches('.');
        let digest = fingerprint.strip_prefix("SHA256:")?;
        if STANDARD_NO_PAD.decode(digest).ok()?.len() != 32 {
            return None;
        }
        Some(Self {
            host: host.into(),
            algorithm: algorithm.into(),
            fingerprint: fingerprint.into(),
            other_keys,
        })
    }
}

pub(crate) struct Review {
    id: String,
    key: HostPrompt,
    decision: oneshot::Sender<bool>,
}

impl Review {
    pub(super) fn message(&self) -> String {
        serde_json::json!({
            "type":"host_key",
            "id": self.id,
            "key": self.key,
            "timeout": REVIEW_TIMEOUT.as_secs(),
        })
        .to_string()
    }

    pub(super) fn answer(pending: &mut Option<Self>, id: &str, approved: bool) {
        if pending.as_ref().is_some_and(|p| p.id == id) {
            if let Some(review) = pending.take() {
                let _ = review.decision.send(approved);
            }
        }
    }
}

pub(super) async fn confirm(key: HostPrompt, channel: &mpsc::Sender<Review>) -> bool {
    let (decision, answer) = oneshot::channel();
    let review = Review {
        id: random_token(18),
        key,
        decision,
    };
    if channel.try_send(review).is_err() {
        return false;
    }
    matches!(
        tokio::time::timeout(REVIEW_TIMEOUT, answer).await,
        Ok(Ok(true))
    )
}

pub(super) fn exit_diagnostic(code: Option<u32>, tail: &[u8]) -> Option<&'static str> {
    if code != Some(255) {
        return None;
    }
    diagnostic(&String::from_utf8_lossy(tail))
        .or(Some("SSH 连接异常结束，请查看终端输出并核对主机设置。"))
}

pub(crate) fn diagnostic(stderr: &str) -> Option<&'static str> {
    let text = stderr.to_ascii_lowercase();
    if text.contains("remote host identification has changed")
        || text.contains("host key has changed")
    {
        Some("服务器主机密钥与已有记录冲突。请通过独立渠道核对指纹和变更原因，保留原有记录。")
    } else if text.contains("revoked host key") {
        Some("这台服务器的主机密钥已被撤销，请联系管理员核实。")
    } else if text.contains("host key verification failed")
        || text.contains("you have requested strict checking")
    {
        Some("SSH 主机身份未通过验证。请在当前操作中核对主机指纹，或通过内置终端确认主机身份后重试。")
    } else if text.contains("permission denied (") || text.contains("authentication failed") {
        Some("SSH 认证失败，请核对登录账号、密钥、密码和服务器允许的认证方式。")
    } else if text.contains("could not resolve hostname") {
        Some("无法解析主机名，请核对地址、DNS 和跳板机设置。")
    } else if text.contains("connection refused") {
        Some("SSH 端口拒绝连接，请核对端口及服务器 SSH 服务状态。")
    } else if text.contains("connection timed out") || text.contains("operation timed out") {
        Some("连接超时，请检查网络、VPN、端口和跳板机设置。")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prompt() -> String {
        format!("The authenticity of host '[server.invalid]:2222 ([192.0.2.4]:2222)' can't be established.\r\nED25519 key fingerprint is SHA256:{}.\r\nThis key is not known by any other names.\r\nAre you sure you want to continue connecting (yes/no/[fingerprint])? ", STANDARD_NO_PAD.encode([8u8;32]))
    }

    #[test]
    fn allow_proxy_host_without_a_resolved_ip_and_multiline_key_notice() {
        let raw = prompt()
            .replace("[192.0.2.4]:2222", "<no hostip for proxy command>")
            .replace(
                "established.",
                "established\nbut keys of different type are already known for this host.",
            );
        let parsed = HostPrompt::parse(&raw).unwrap();
        assert_eq!(parsed.host, "[server.invalid]:2222");
        assert!(parsed.other_keys);
        assert!(HostPrompt::parse(&raw.replace("but keys", "unrecognized")).is_none());
    }

    #[test]
    fn accept_only_complete_openssh_prompts() {
        assert_eq!(HostPrompt::parse(&prompt()).unwrap().algorithm, "ED25519");
        let variant = prompt().replace("is SHA", "is: SHA").replace(
            "established.",
            "established, but keys of different type are already known for this host.",
        );
        assert!(HostPrompt::parse(&variant).unwrap().other_keys);
        for bad in [
            prompt().replace("SHA256:", "MD5:"),
            prompt().replace("SHA256:", "SHA256:xx"),
            prompt().replace("server.", "\x1bserver."),
            prompt().replace("yes/no/", ""),
            "password:".into(),
        ] {
            assert!(HostPrompt::parse(&bad).is_none());
        }
    }

    #[tokio::test]
    async fn decision_is_single_use_and_bound_to_its_own_challenge() {
        let (tx, mut rx) = mpsc::channel(1);
        for approved in [true, false] {
            let sender = tx.clone();
            let task = tokio::spawn(async move {
                confirm(HostPrompt::parse(&prompt()).unwrap(), &sender).await
            });
            let mut pending = rx.recv().await;
            Review::answer(&mut pending, "other-session", true);
            assert!(pending.is_some());
            let id = pending.as_ref().unwrap().id.clone();
            Review::answer(&mut pending, &id, approved);
            Review::answer(&mut pending, &id, !approved);
            assert!(pending.is_none());
            assert_eq!(task.await.unwrap(), approved);
        }
        drop(rx);
        assert!(!confirm(HostPrompt::parse(&prompt()).unwrap(), &tx).await);
    }

    #[test]
    fn terminal_output_alone_does_not_mark_a_failed_login() {
        let log = b"Permission denied (publickey).";
        for code in [None, Some(0), Some(1)] {
            assert_eq!(exit_diagnostic(code, log), None);
        }
        assert!(exit_diagnostic(Some(255), log)
            .unwrap()
            .contains("认证失败"));
    }

    #[test]
    fn changed_identity_has_priority_over_generic_failure() {
        assert!(diagnostic(
            "REMOTE HOST IDENTIFICATION HAS CHANGED!\nHost key verification failed."
        )
        .unwrap()
        .contains("冲突"));
        assert!(diagnostic("Host key verification failed.")
            .unwrap()
            .contains("内置终端"));
        assert!(diagnostic("Permission denied (publickey).")
            .unwrap()
            .contains("认证失败"));
        assert_eq!(diagnostic("some other failure"), None);
    }
}
