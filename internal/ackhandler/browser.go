package ackhandler

import "github.com/anonymous-sushi/quic-go/internal/protocol"

// ImitateChromium makes the packet handlers of a client behave like Chromium's. It
// must be called before the first packet is sent.
func ImitateChromium(sent SentPacketHandler) {
	h := sent.(*sentPacketHandler)
	h.chromium = true
	h.pns.sequential = true
}

// skipPacketNumber leaves out a packet number, to elicit an immediate ACK.
func (h *sentPacketHandler) skipPacketNumber() {
	h.hist.SkippedPacket(h.PopPacketNumber(protocol.PacketNumberSpaceAppData))
}
