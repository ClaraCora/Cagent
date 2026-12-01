//! A report delta is relative to the most recent full report on this socket.
//! Each delta carries both absolute counters; losing/coalescing a report cannot
//! lose bytes or turn a failed network read into a zero.
use crate::{collect::Metrics, notify, Message};
use serde::ser::{SerializeMap, Serializer};
use serde::Serialize;

pub const HEADER: &str = "x-cmonitor-report-codec";
pub const CODEC: &str = "delta-v1";
const REFRESH: u8 = 60;

#[derive(Default)]
pub struct Encoder {
    epoch: u64,
    age: u8,
    base: Option<Metrics>,
}

impl Encoder {
    pub fn encode(&mut self, current: Metrics) -> serde_json::Result<Message> {
        if let Some(base) = &self.base {
            if self.age < REFRESH && base.boot_id == current.boot_id {
                let changes = Changes { base, current: &current };
                let message = notify(
                    "report.delta",
                    (self.epoch, current.uptime, current.net_rx_total, current.net_tx_total, changes),
                )?;
                self.age += 1;
                return Ok(message);
            }
        }
        self.epoch += 1;
        let message = notify("report.full", (self.epoch, &current))?;
        self.base = Some(current);
        self.age = 1;
        Ok(message)
    }
}

struct Changes<'a> {
    base: &'a Metrics,
    current: &'a Metrics,
}

impl Serialize for Changes<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        macro_rules! changed {
            ($($field:ident),+) => {
                $(if self.current.$field != self.base.$field {
                    map.serialize_entry(stringify!($field), &self.current.$field)?;
                })+
            }
        }
        changed!(
            cpu,
            load,
            mem_total,
            mem_used,
            swap_total,
            swap_used,
            disk_total,
            disk_used,
            disk_sample_age,
            disk_sample_complete,
            disk_failed_mounts,
            net_rx,
            net_tx,
            tcp,
            udp,
            procs
        );
        map.end()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn decode(message: Message) -> Value {
        serde_json::from_str(message.to_text().unwrap()).unwrap()
    }

    #[test]
    fn negotiated_frames_reset_on_connect_refresh_and_changed_interface_scope() {
        let mut encoder = Encoder::default();
        let sample = Metrics {
            boot_id: "boot:if:1".into(),
            net_rx_total: Some(9_007_199_254_740_993),
            net_tx_total: Some(15),
            ..Default::default()
        };
        let full = decode(encoder.encode(sample.clone()).unwrap());
        assert_eq!(full["method"], "report.full");
        assert_eq!(full["params"], json!([1, sample]));
        let changed = Metrics {
            uptime: 2,
            mem_used: 1000,
            disk_sample_age: Some(1),
            net_rx_total: None,
            net_tx_total: None,
            ..sample.clone()
        };
        let delta = decode(encoder.encode(changed).unwrap());
        assert_eq!(delta["params"], json!([1,2,null,null,{"mem_used":1000,"disk_sample_age":1}]));
        // A field which returns to the baseline value needs no change record.
        let frame = encoder.encode(sample.clone()).unwrap();
        assert!(
            frame.to_text().unwrap().len() * 2 < notify("report", &sample).unwrap().to_text().unwrap().len()
        );
        assert_eq!(decode(frame)["params"], json!([1, 0, 9_007_199_254_740_993u64, 15, {}]));
        for _ in 3..REFRESH {
            assert_eq!(decode(encoder.encode(sample.clone()).unwrap())["method"], "report.delta");
        }
        assert_eq!(decode(encoder.encode(sample.clone()).unwrap())["params"][0], 2);
        let other = Metrics { boot_id: "boot:if:2".into(), ..sample.clone() };
        assert_eq!(decode(encoder.encode(other).unwrap())["method"], "report.full");
        assert_eq!(decode(Encoder::default().encode(sample).unwrap())["params"][0], 1);
    }
}
