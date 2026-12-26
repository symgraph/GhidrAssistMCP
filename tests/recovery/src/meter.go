package main

type Meter struct {
	Units  int32
	Rate   int16
	Active bool
	Zone   uint8
	Label  string
}

//go:noinline
func quoteMeter(m *Meter, credit int) int {
	if !m.Active {
		return -1
	}
	gross := int(m.Units)*int(m.Rate) + int(m.Zone)
	println("meter.go", m.Label, gross)
	if gross > credit {
		return gross - credit
	}
	return 0
}

func main() {
	first := Meter{12, 5, true, 2, "north"}
	println("invoice", invoice(&first))
}
