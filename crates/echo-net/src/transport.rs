//! QUIC 4-level stream priority scheduler (`P0` AV/Control > `P1` Chat/ACK > `P2` Sync/Thumb >
//! `P3` 1 MiB FileChunk) carrying `EchoFrameV2` frames without head-of-line blocking.

use std::collections::VecDeque;

use bytes::Bytes;
use echo_proto::{EchoFrameV2, StreamType};

use crate::error::NetError;

/// Strict 4-level QUIC stream priority per `PLAN_v2.1.md` §7.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum StreamPriority {
    /// Highest: Real-time audio/video frames, NAT hole-punching, keepalive control.
    P0RealtimeControl = 0,
    /// High: Interactive chat messages, ratchet packets, ACKs.
    P1ChatAndAck = 1,
    /// Medium: ThumbHash previews, multi-device encrypted OpLog sync.
    P2SyncAndThumb = 2,
    /// Low: 1 MiB BLAKE3 Merkle encrypted file chunks.
    P3FileChunk = 3,
}

impl StreamPriority {
    /// Maps an [`EchoFrameV2`] `StreamType` to its default QUIC stream priority.
    #[inline]
    pub const fn for_stream_type(st: StreamType) -> Self {
        match st {
            StreamType::Control | StreamType::CallSignaling | StreamType::Route => {
                Self::P0RealtimeControl
            }
            StreamType::Chat | StreamType::Routed => Self::P1ChatAndAck,
            StreamType::Sync => Self::P2SyncAndThumb,
            StreamType::FileChunk => Self::P3FileChunk,
        }
    }

    /// Converts a raw priority index (`0..=3`, e.g. from `RoutedEnvelope.priority`) into [`StreamPriority`].
    #[inline]
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::P0RealtimeControl,
            1 => Self::P1ChatAndAck,
            2 => Self::P2SyncAndThumb,
            _ => Self::P3FileChunk,
        }
    }
}

/// Outbound priority queue ensuring large file transfers (`P3`) never starve real-time calls (`P0`)
/// or interactive chat (`P1`).
#[derive(Debug, Default)]
pub struct PriorityFrameQueue {
    queues: [VecDeque<Bytes>; 4],
}

impl PriorityFrameQueue {
    /// Encodes and enqueues an [`EchoFrameV2`] into its matching priority lane.
    pub fn enqueue(&mut self, frame: &EchoFrameV2) -> Result<(), NetError> {
        let prio = StreamPriority::for_stream_type(frame.stream_type);
        self.enqueue_with_priority(frame, prio)
    }

    /// Encodes and enqueues an [`EchoFrameV2`] using an explicit [`StreamPriority`]
    /// (used by `StreamType::Routed` to inherit inner payload priority).
    pub fn enqueue_with_priority(
        &mut self,
        frame: &EchoFrameV2,
        prio: StreamPriority,
    ) -> Result<(), NetError> {
        let wire = frame.encode()?;
        self.queues[prio as usize].push_back(wire);
        Ok(())
    }

    /// Dequeues the highest-priority pending wire frame (`P0` -> `P1` -> `P2` -> `P3`).
    pub fn dequeue(&mut self) -> Option<(StreamPriority, Bytes)> {
        const ORDER: [StreamPriority; 4] = [
            StreamPriority::P0RealtimeControl,
            StreamPriority::P1ChatAndAck,
            StreamPriority::P2SyncAndThumb,
            StreamPriority::P3FileChunk,
        ];
        for prio in ORDER {
            if let Some(buf) = self.queues[prio as usize].pop_front() {
                return Some((prio, buf));
            }
        }
        None
    }

    /// Returns total queued frames across all 4 priority lanes.
    pub fn len(&self) -> usize {
        self.queues.iter().map(VecDeque::len).sum()
    }

    /// Returns `true` if all priority lanes are empty.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
