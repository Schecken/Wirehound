package capture

import (
	"bytes"
	"encoding/binary"
	"errors"
)

func Export(frames []Frame) ([]byte, error) {
	if len(frames) < 1 || len(frames) > 64 {
		return nil, errors.New("select 1–64 packets")
	}
	return encode(frames), nil
}
func encode(frames []Frame) []byte {
	var out bytes.Buffer
	put := func(ns ...uint32) {
		for _, n := range ns {
			binary.Write(&out, binary.LittleEndian, n)
		}
	}
	put(0x0a0d0d0a, 28, 0x1a2b3c4d, 1, 0xffffffff, 0xffffffff, 28)
	ids := map[int]uint32{}
	for _, f := range frames {
		id, ok := ids[f.Interface]
		if !ok {
			id = uint32(len(ids))
			ids[f.Interface] = id
			put(1, 32, uint32(f.Link), MaxFrame, 0x00010009, 9, 0, 32)
		}
		padded := (len(f.Data) + 3) &^ 3
		size := uint32(32 + padded)
		put(6, size, id, uint32(f.NS>>32), uint32(f.NS), uint32(len(f.Data)), uint32(f.Original))
		out.Write(f.Data)
		out.Write(make([]byte, padded-len(f.Data)))
		put(size)
	}
	return out.Bytes()
}
