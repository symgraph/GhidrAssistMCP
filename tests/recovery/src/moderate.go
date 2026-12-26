package main

type Discount interface{ Apply(int) int }
type Percent int
type Flat int

func (p Percent) Apply(n int) int { return n - n*int(p)/100 }
func (f Flat) Apply(n int) int    { return n - int(f) }

//go:noinline
func totalLedger(rows []Meter, plans map[uint8]Discount) int {
	sum := 0
	for i := range rows {
		price := quoteMeter(&rows[i], 1)
		if plan, ok := plans[rows[i].Zone]; ok && price > 0 {
			sum += plan.Apply(price)
		}
	}
	return sum
}

func invoice(m *Meter) int {
	rows := []Meter{*m, {7, 4, true, 1, "west"}, {6, 2, false, 4, "idle"}}
	return totalLedger(rows, map[uint8]Discount{2: Percent(10), 1: Flat(3)})
}
