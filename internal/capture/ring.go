package capture

import (
	"encoding/binary"
	"time"
)

// Layout of TPACKET_V3 blocks, from linux/if_packet.h.
const (
	blkStatusOff   = 8  // tpacket_block_desc.hdr.bh1.block_status
	blkNumPktsOff  = 12 // .num_pkts
	blkFirstPktOff = 16 // .offset_to_first_pkt

	tp3HdrLen     = 48 // TPACKET_ALIGN(sizeof(struct tpacket3_hdr))
	sllPktTypeOff = tp3HdrLen + 10

	statusVLANValid = 0x10
	packetOutgoing  = 4
)

// walkBlock calls fn for each packet in a block. The kernel writes these
// blocks, but lengths are still checked so a surprise cannot crash us.
func walkBlock(b []byte, skipOutgoing bool, fn func(Frame)) {
	ne := binary.NativeEndian
	if len(b) < 48 {
		return
	}
	off := int(ne.Uint32(b[blkFirstPktOff:]))
	for range ne.Uint32(b[blkNumPktsOff:]) {
		if off < 0 || off+tp3HdrLen+20 > len(b) {
			return
		}
		h := b[off:]
		next, snap, wire := int(ne.Uint32(h)), int(ne.Uint32(h[12:])), int(ne.Uint32(h[16:]))
		mac := int(ne.Uint16(h[24:]))
		if mac+snap > len(h) {
			return
		}
		if !skipOutgoing || h[sllPktTypeOff] != packetOutgoing {
			f := Frame{
				Data:    h[mac : mac+snap],
				Time:    time.Unix(int64(ne.Uint32(h[4:])), int64(ne.Uint32(h[8:]))),
				WireLen: wire,
			}
			if ne.Uint32(h[20:])&statusVLANValid != 0 {
				f.VLAN = uint16(ne.Uint32(h[32:])) & 0x0fff
			}
			fn(f)
		}
		if next == 0 {
			return
		}
		off += next
	}
}
