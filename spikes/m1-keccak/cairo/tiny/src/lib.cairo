// The smallest program for the spike: a few field operations, no builtins.
#[executable]
fn main() -> felt252 {
    let a: felt252 = 3;
    let b = a * a + 1;
    b * b + a
}
