use super::{Instance, Record, Runtime};
use crate::native::{FortiRecovery, FortiRecoveryState::*};
use crate::openvpn_auth::{Authentication, now};
use crate::store::{private_read, private_write};
use serde_json::Value;
use std::fs::{self, File};
use std::io;
use std::path::PathBuf;

const DELAYS: [u64; 3] = [10, 30, 90];

#[derive(Debug)]
pub(super) enum Failure {
    TunnelDown,
    Transport,
    Certificate,
}
impl Failure {
    fn reason(&self) -> &'static str {
        match self {
            Self::TunnelDown => "native_tunnel_down",
            Self::Transport => "forti_transport_unavailable",
            Self::Certificate => "server_certificate_verification_failed",
        }
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(self.reason())
    }
}
impl std::error::Error for Failure {}
impl From<Failure> for io::Error {
    fn from(failure: Failure) -> Self {
        io::Error::other(failure)
    }
}

pub(super) fn failure_reason(auth: &Authentication, error: &io::Error) -> &'static str {
    if auth.reason == "authentication_rejected" {
        return "authentication_rejected";
    }
    match error
        .get_ref()
        .and_then(|error| error.downcast_ref::<Failure>())
    {
        Some(Failure::TunnelDown) if auth.state != "authenticated" => "native_client_exited",
        Some(failure) => failure.reason(),
        None => "native_runtime_failed",
    }
}

fn recoverable(reason: &str) -> bool {
    matches!(reason, "native_tunnel_down" | "forti_transport_unavailable")
}

impl Runtime {
    fn forti_recovery_path(&self, record: &Record) -> PathBuf {
        self.root
            .join(format!("{}.forti-recovery", record.prepared.generation))
    }

    pub(super) fn clear_forti_recovery_file(&self, record: &Record) -> io::Result<()> {
        let path = self.forti_recovery_path(record);
        match private_read(&path, 4096) {
            Ok(_) => {
                fs::remove_file(path)?;
                File::open(&self.root)?.sync_all()
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    pub(super) fn clear_forti_recovery(&self, instance: &mut Instance) -> io::Result<()> {
        if instance.forti_recovery.is_some() {
            self.clear_forti_recovery_file(&instance.record)?;
            instance.forti_recovery = None;
        }
        Ok(())
    }

    fn save_forti_recovery(
        &self,
        instance: &mut Instance,
        recovery: FortiRecovery,
    ) -> io::Result<()> {
        private_write(&self.forti_recovery_path(&instance.record), &recovery)?;
        instance.forti_recovery = Some(recovery);
        Ok(())
    }

    pub(super) fn restore_instance(&self, record: &Record) -> io::Result<Instance> {
        if record.profile["protocol"] != "forti" {
            return self.start(record.clone(), true);
        }
        let mut recovery: FortiRecovery =
            match private_read(&self.forti_recovery_path(record), 4096) {
                Ok(data) => serde_json::from_slice(&data)
                    .map_err(|_| crate::invalid("invalid Forti recovery state"))?,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    return self.start(record.clone(), true);
                }
                Err(error) => return Err(error),
            };
        let mut instance = self.start(record.clone(), false)?;
        if recovery.state == Connecting {
            // An interrupted authentication may already have reached the gateway.
            recovery.state = OperatorAction;
            recovery.reason = "forti_authentication_interrupted".into();
        } else if recovery.state == Verifying {
            schedule(&mut recovery, "native_tunnel_down");
        }
        if !record.paused {
            instance.auth.fail(&recovery.reason);
        }
        self.save_forti_recovery(&mut instance, recovery)?;
        Ok(instance)
    }

    pub(super) fn recover_forti(
        &self,
        instance: &mut Instance,
        session: &Value,
    ) -> io::Result<Value> {
        if instance.record.profile["protocol"] != "forti"
            || session.as_str() != Some(&instance.auth.session)
            || instance.record.paused
            || !instance.auth.remembered
            || instance.client.is_some()
            || !recoverable(&instance.auth.reason)
            || (instance.forti_recovery.is_none() && instance.auth.reason != "native_tunnel_down")
        {
            return Ok(Self::observation(instance));
        }
        let Some(mut recovery) = instance.forti_recovery.clone() else {
            let mut recovery = FortiRecovery {
                state: Waiting,
                attempts: 0,
                next_retry_at: None,
                reason: String::new(),
            };
            schedule(&mut recovery, &instance.auth.reason);
            self.save_forti_recovery(instance, recovery)?;
            return Ok(Self::observation(instance));
        };
        if recovery.state != Waiting || recovery.next_retry_at.is_none_or(|due| due > now()) {
            return Ok(Self::observation(instance));
        }
        recovery.state = Connecting;
        recovery.attempts += 1;
        recovery.next_retry_at = None;
        self.save_forti_recovery(instance, recovery.clone())?;
        let started = self.restart(instance, true).is_ok() && instance.client.is_some();
        instance.forti_recovery = Some(recovery.clone());
        if !started {
            recovery.state = OperatorAction;
            recovery.reason = "native_restart_failed".into();
            self.save_forti_recovery(instance, recovery)?;
        }
        Ok(Self::observation(instance))
    }

    pub(super) fn observe_forti_recovery(&self, instance: &mut Instance) {
        let Some(mut recovery) = instance.forti_recovery.clone() else {
            return;
        };
        let reason = &instance.auth.reason;
        match recovery.state {
            Connecting if instance.auth.state == "authenticated" => recovery.state = Verifying,
            Waiting | Connecting | Verifying
                if instance.record.paused || !instance.auth.remembered =>
            {
                recovery.state = OperatorAction;
                recovery.next_retry_at = None;
                recovery.reason = if instance.record.paused {
                    "operator_stopped"
                } else {
                    "credentials_not_remembered"
                }
                .into();
            }
            Connecting | Verifying if instance.client.is_none() && recoverable(reason) => {
                schedule(&mut recovery, reason);
            }
            Connecting | Verifying
                if instance.client.is_none()
                    || matches!(
                        instance.auth.state.as_str(),
                        "failed"
                            | "expired"
                            | "browser_required"
                            | "credentials_required"
                            | "challenge_required"
                    ) =>
            {
                recovery.state = OperatorAction;
                recovery.reason = reason.clone();
            }
            _ => return,
        }
        if self
            .save_forti_recovery(instance, recovery.clone())
            .is_err()
        {
            recovery.state = OperatorAction;
            recovery.reason = "forti_recovery_state_unwritable".into();
            instance.forti_recovery = Some(recovery);
        }
    }
}

fn schedule(recovery: &mut FortiRecovery, reason: &str) {
    recovery.reason = reason.into();
    recovery.next_retry_at = DELAYS.get(recovery.attempts).map(|delay| now() + delay);
    recovery.state = if recovery.next_retry_at.is_some() {
        Waiting
    } else {
        Exhausted
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recovery_budget_schedules_three_attempts_and_then_stops() {
        let start = now();
        let mut recovery = FortiRecovery {
            state: Waiting,
            attempts: 0,
            next_retry_at: None,
            reason: String::new(),
        };
        for delay in [10, 30, 90] {
            schedule(&mut recovery, "native_tunnel_down");
            assert!(recovery.state == Waiting);
            assert!((start + delay..=now() + delay).contains(&recovery.next_retry_at.unwrap()));
            recovery.attempts += 1;
        }
        schedule(&mut recovery, "forti_transport_unavailable");
        assert!(recovery.state == Exhausted);
        assert!(recovery.next_retry_at.is_none());
        assert_eq!(recovery.attempts, 3);
    }

    #[test]
    fn terminal_authentication_errors_cannot_trigger_reconnect() {
        let mut auth = Authentication::new(Default::default(), true).unwrap();
        auth.authenticated("native_tunnel_ready");
        assert!(recoverable(failure_reason(
            &auth,
            &Failure::TunnelDown.into()
        )));
        assert!(!recoverable(failure_reason(
            &auth,
            &Failure::Certificate.into()
        )));
        auth.fail("authentication_rejected");
        assert!(!recoverable(failure_reason(
            &auth,
            &Failure::TunnelDown.into()
        )));
    }
}
