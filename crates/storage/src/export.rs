use anyhow::Result;

use crate::{Filter, Store};

#[derive(Clone, Copy, Debug)]
pub enum Format {
    Json,
    Csv,
}

pub struct Export {
    filter: Filter,
    format: Format,
    started: bool,
    emitted: bool,
    finished: bool,
}

impl Export {
    pub fn new(format: Format, filter: Filter) -> Self {
        Self {
            format,
            filter: Filter {
                limit: Some(200),
                ..filter
            },
            started: false,
            emitted: false,
            finished: false,
        }
    }

    pub async fn next(&mut self, store: &Store) -> Result<Option<Vec<u8>>> {
        if self.finished {
            return Ok(None);
        }
        let page = store.alerts(self.filter).await?;
        let mut buffer = Vec::new();
        match self.format {
            Format::Json => {
                if !self.started {
                    buffer.push(b'[');
                }
                for record in page.items {
                    if self.emitted {
                        buffer.push(b',');
                    }
                    serde_json::to_writer(&mut buffer, &record)?;
                    self.emitted = true;
                }
                if page.next_before.is_none() {
                    buffer.extend(b"]\n");
                }
            }
            Format::Csv => {
                let mut writer = csv::Writer::from_writer(&mut buffer);
                if !self.started {
                    writer.write_record([
                        "id",
                        "run_id",
                        "incident_id",
                        "time_ns",
                        "source",
                        "peer",
                        "protocol",
                        "signal",
                        "score",
                        "severity",
                        "evidence",
                    ])?;
                }
                for record in page.items {
                    let alert = record.alert;
                    writer.serialize((
                        record.id,
                        record.run_id,
                        record.incident_id,
                        alert.time_ns,
                        alert.source.to_string(),
                        alert.peer.map(|peer| peer.to_string()),
                        alert.protocol,
                        alert.signal,
                        alert.score,
                        alert.severity,
                        serde_json::to_string(&alert.evidence)?,
                    ))?;
                }
                writer.flush()?;
            }
        }
        self.started = true;
        self.finished = page.next_before.is_none();
        self.filter.before = page.next_before;
        Ok(Some(buffer))
    }
}
