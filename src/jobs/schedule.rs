use anyhow::{Context, Result, ensure};
use k8s_openapi::{api::batch::v1::Job, jiff::Timestamp};
use kube::{Api, ResourceExt, api::ListParams};

use super::{
    identity::{Identity, request_hash},
    outcome::{Phase, phase},
    runtime::api_error,
};

const SERIES: &str = "tunnellb.io/operation-id";
const ATTEMPT: &str = "tunnellb.io/attempt";
const RETRIES: &str = "tunnellb.io/retries";
const PERIOD: i64 = 600;

/// Job metadata carries the retry count through restarts. A new request or
/// worker configuration starts a separate series. Kubernetes handles Pod
/// retries within one Job before this backoff takes effect.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct Attempt {
    number: u64,
    retries: u8,
}

impl Attempt {
    pub(super) fn hash(self, series: &str) -> String {
        if self == Self::default() {
            return series.into();
        }

        request_hash(
            series.as_bytes(),
            &format!("{}:{}", self.number, self.retries),
        )
    }

    pub(super) fn stamp(self, job: &mut Job, series: &str) {
        job.labels_mut().insert(SERIES.into(), series[..32].into());
        job.annotations_mut().extend([
            (ATTEMPT.into(), self.number.to_string()),
            (RETRIES.into(), self.retries.to_string()),
        ]);
    }

    fn read(job: &Job, series: &Identity) -> Result<Self> {
        let annotation = |key| {
            job.annotations()
                .get(key)
                .context("missing SSH attempt metadata")
        };
        let attempt = Self {
            number: annotation(ATTEMPT)?.parse()?,
            retries: annotation(RETRIES)?.parse()?,
        };
        let hash = attempt.hash(&series.hash);
        let id = Identity {
            hash: hash.clone(),
            name: format!("job-{}", &hash[..32]),
            ..series.clone()
        };
        id.verify(&job.metadata, None)?;
        ensure!(
            job.labels().get(SERIES).map(String::as_str) == Some(&series.hash[..32])
                && attempt.retries <= 4,
            "SSH attempt does not match the operation"
        );

        Ok(attempt)
    }

    fn next(self, job: &Job, offset: i64, now: i64) -> Result<Self> {
        let state = phase(job);

        if state == Phase::Pending {
            return Ok(self);
        }

        let Some(finished) = finished_at(job, state) else {
            return Ok(self);
        };
        let (delay, retries) = match state {
            Phase::Failed => ((60 << self.retries).min(PERIOD), (self.retries + 1).min(4)),
            Phase::Complete => (PERIOD - (finished - offset).rem_euclid(PERIOD), 0),
            Phase::Pending => unreachable!(),
        };

        if now < finished + delay {
            return Ok(self);
        }

        Ok(Self {
            number: self.number.checked_add(1).context("SSH attempt overflow")?,
            retries,
        })
    }
}

fn finished_at(job: &Job, state: Phase) -> Option<i64> {
    let status = job.status.as_ref()?;
    let terminal = if state == Phase::Complete {
        "Complete"
    } else {
        "Failed"
    };

    status
        .conditions
        .iter()
        .flatten()
        .find(|condition| condition.status == "True" && condition.type_ == terminal)
        .and_then(|condition| condition.last_transition_time.as_ref())
        .or(status.completion_time.as_ref())
        .or(job.metadata.creation_timestamp.as_ref())
        .map(|time| time.0.as_second())
}

/// Only the latest verified Job can advance the series. Pending work is polled
/// across time boundaries. A stable offset spreads successful repairs across
/// the period without changing the publication's connector template.
pub(super) async fn select(jobs: &Api<Job>, series: &Identity) -> Result<(Attempt, Option<Job>)> {
    let selector = format!("{SERIES}={}", &series.hash[..32]);
    let history = jobs
        .list(&ListParams::default().labels(&selector))
        .await
        .map_err(|error| api_error("list SSH attempts", error))?;
    let mut latest = None;

    for job in history {
        let attempt = Attempt::read(&job, series)?;

        if latest
            .as_ref()
            .is_none_or(|(current, _): &(Attempt, Job)| attempt.number > current.number)
        {
            latest = Some((attempt, job));
        }
    }

    let Some((attempt, job)) = latest else {
        return Ok((Attempt::default(), None));
    };
    let offset = i64::from_str_radix(&series.hash[..8], 16)? % PERIOD;
    let desired = attempt.next(&job, offset, Timestamp::now().as_second())?;

    Ok((desired, (desired == attempt).then_some(job)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn terminal(condition: &str) -> Job {
        serde_json::from_value(json!({
            "status": {
                "conditions": [{
                    "type": condition,
                    "status": "True",
                    "lastTransitionTime": "1970-01-01T00:10:00Z",
                }],
            },
        }))
        .unwrap()
    }

    #[test]
    fn failure_backoff_uses_the_terminal_timestamp_and_caps_at_ten_minutes() {
        let failed = terminal("Failed");
        let mut attempt = Attempt::default();

        for delay in [60, 120, 240, 480, 600, 600] {
            let early = attempt.next(&failed, 0, 600 + delay - 1).unwrap();
            let due = attempt.next(&failed, 0, 600 + delay).unwrap();

            assert_eq!(early, attempt);
            assert_eq!(due.number, attempt.number + 1);
            assert_ne!(due.hash("operation"), attempt.hash("operation"));
            attempt = due;
        }
    }

    #[test]
    fn a_success_resets_the_backoff_and_uses_the_next_staggered_slot() {
        let succeeded = terminal("Complete");
        let retry = Attempt {
            number: 7,
            retries: 4,
        };

        for (offset, due) in [(0, 1200), (1, 601), (521, 1121)] {
            assert_eq!(retry.next(&succeeded, offset, due - 1).unwrap(), retry,);
            let repair = retry.next(&succeeded, offset, due).unwrap();
            assert_eq!(repair.number, 8);
            assert_eq!(repair.retries, 0);
        }
    }

    #[test]
    fn time_boundaries_never_replace_a_running_job() {
        let pending = terminal("FailureTarget");
        let attempt = Attempt::default();

        assert_eq!(attempt.next(&pending, 0, 6000).unwrap(), attempt);
    }
}
