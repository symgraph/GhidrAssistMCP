#[repr(C)]
struct Meter {
    units: i32,
    rate: i16,
    active: bool,
    zone: u8,
    label: &'static str,
}

#[inline(never)]
fn quote_meter(m: &Meter, credit: i32) -> i32 {
    if !m.active {
        return -1;
    }
    let gross = m.units * i32::from(m.rate) + i32::from(m.zone);
    println!("meter.rs {} gross={gross}", m.label);
    (gross - credit).max(0)
}

#[cfg(moderate)]
mod ledger {
    use super::*;
    trait Discount {
        fn apply(&self, n: i32) -> i32;
    }
    struct Percent(i32);
    struct Flat(i32);
    impl Discount for Percent {
        fn apply(&self, n: i32) -> i32 {
            n - n * self.0 / 100
        }
    }
    impl Discount for Flat {
        fn apply(&self, n: i32) -> i32 {
            n - self.0
        }
    }
    #[inline(never)]
    fn total_ledger(rows: &[Meter], plans: &[&dyn Discount]) -> i32 {
        let mut sum = 0;
        for m in rows {
            let price = quote_meter(m, 1);
            if price > 0 {
                sum += plans[usize::from(m.zone & 1)].apply(price);
            }
        }
        sum
    }
    pub fn invoice(first: Meter) -> i32 {
        let west = Meter {
            units: 7,
            rate: 4,
            active: true,
            zone: 1,
            label: "west",
        };
        let idle = Meter {
            active: false,
            label: "idle",
            ..west
        };
        total_ledger(&[first, west, idle], &[&Percent(10), &Flat(3)])
    }
}

fn main() {
    let first = std::hint::black_box(Meter {
        units: 12,
        rate: 5,
        active: true,
        zone: 2,
        label: "north",
    });
    #[cfg(moderate)]
    let value = ledger::invoice(first);
    #[cfg(not(moderate))]
    let value = quote_meter(&first, std::hint::black_box(1));
    println!("invoice={value}");
}
