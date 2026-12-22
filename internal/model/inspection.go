package model

import "wirehound/internal/capture"

type Selection struct {
	Filter
	Device, Conversation string
	After, Packet        int
}
type Group struct {
	Name         string
	Count, Bytes int64
}
type Packet struct {
	Number, Length, Original int
	Time, Direction          string
}
type Inspection struct {
	Stats         capture.Stats
	Groups        []Group
	Packets       []Packet
	Next          int
	Detail        *capture.Frame
	Dump, Problem string
}
