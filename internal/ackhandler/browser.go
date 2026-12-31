package ackhandler

import (
	"time"

	"github.com/anonymous-sushi/quic-go/internal/protocol"
	"github.com/anonymous-sushi/quic-go/internal/utils"
)

// ImitateChromium makes the packet handlers of a client behave like Chromium's. It
// must be called before the first packet is sent.
func ImitateChromium(sent SentPacketHandler, received *ReceivedPacketHandler, rttStats *utils.RTTStats) {
	h := sent.(*sentPacketHandler)
	h.chromium = true
	h.pns.sequential = true
	rttStats.SetInitialPTO(3 * utils.DefaultInitialRTT)
	received.appDataPackets.decimation = &ackDecimation{rttStats: rttStats, first: protocol.InvalidPacketNumber}
}

// ackDecimation makes ACKs rarer once a peer has sent a number of packets.
type ackDecimation struct {
	rttStats *utils.RTTStats
	first    protocol.PacketNumber // the lowest received
}

// limits returns how many packets an ACK may wait for, and for how long.
func (d *ackDecimation) limits(pn protocol.PacketNumber) (packets int, delay time.Duration) {
	if d.first == protocol.InvalidPacketNumber || pn < d.first {
		d.first = pn
	}
	if pn < d.first+100 {
		return packetsBeforeAck, MaxAckDelay
	}
	return 10, max(time.Millisecond, min(MaxAckDelay, d.rttStats.MinRTT()/4))
}

// AckDue reports whether a connection that imitates Chromium must send an ACK before
// it processes further packets.
func (h *ReceivedPacketHandler) AckDue() bool {
	return h.appDataPackets.decimation != nil && h.appDataPackets.ackQueued
}

// skipPacketNumber leaves out a packet number, to elicit an immediate ACK.
func (h *sentPacketHandler) skipPacketNumber() {
	h.hist.SkippedPacket(h.PopPacketNumber(protocol.PacketNumberSpaceAppData))
}
