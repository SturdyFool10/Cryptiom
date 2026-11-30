//! In-process event bus for single-node deployments (RFC 0001 section 19.1).

use cryptiom_eventing::{Event, EventPublisher};
use tokio::sync::broadcast;

/// A broadcast bus. Subscribers that fall behind lose old events, which is safe: delivery is driven
/// by the outbox, and a lagging subscriber re-syncs from storage.
#[derive(Clone)]
pub struct LocalBus {
    tx: broadcast::Sender<Event>,
}

impl LocalBus {
    pub fn new(capacity: usize) -> Self {
        Self { tx: broadcast::channel(capacity).0 }
    }

    pub fn subscribe(&self) -> broadcast::Receiver<Event> {
        self.tx.subscribe()
    }
}

impl EventPublisher for LocalBus {
    fn publish(&self, event: Event) {
        // No subscribers is fine.
        let _ = self.tx.send(event);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cryptiom_core::GuildId;

    #[tokio::test]
    async fn every_subscriber_sees_every_event() {
        let bus = LocalBus::new(16);
        let (mut a, mut b) = (bus.subscribe(), bus.subscribe());
        let g = GuildId::new_v7();
        bus.publish(Event::GuildStateChanged { guild: g, guild_seq: 3 });
        assert_eq!(a.recv().await.unwrap(), Event::GuildStateChanged { guild: g, guild_seq: 3 });
        assert_eq!(b.recv().await.unwrap(), Event::GuildStateChanged { guild: g, guild_seq: 3 });
        LocalBus::new(1).publish(Event::GuildStateChanged { guild: g, guild_seq: 1 }); // no subscribers: no panic
    }
}
