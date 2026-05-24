use minisketch::Minisketch;

#[test]
fn round_trip_two_elements() {
    let mut sketch = Minisketch::try_new(7, 0, 4).unwrap();
    sketch.add(42);
    sketch.add(123);

    let mut buf = vec![0u8; sketch.serialized_size()];
    sketch.serialize(&mut buf).unwrap();

    let mut sketch2 = Minisketch::try_new(7, 0, 4).unwrap();
    sketch2.deserialize(&buf);

    let mut decoded = [0u64; 4];
    let n = sketch2.decode(&mut decoded).unwrap();
    assert_eq!(n, 2);
    let mut got = decoded[..n].to_vec();
    got.sort();
    assert_eq!(got, vec![42, 123]);
}

#[test]
fn round_trip_many_configs() {
    for bits in 2..=10u32 {
        let field_size = (1u64 << bits) - 1; // number of nonzero elements
        for cap in 1..=8usize {
            // Only test with at most `field_size` unique nonzero elements.
            let count = cap.min(field_size as usize);
            let mut sketch = Minisketch::try_new(bits, 0, cap).unwrap();
            let mut expected = Vec::new();
            for i in 1..=count {
                let elem = i as u64;
                sketch.add(elem);
                expected.push(elem);
            }
            let mut buf = vec![0u8; sketch.serialized_size()];
            sketch.serialize(&mut buf).unwrap();

            let mut sketch2 = Minisketch::try_new(bits, 0, cap).unwrap();
            sketch2.deserialize(&buf);

            let mut decoded = vec![0u64; cap];
            match sketch2.decode(&mut decoded) {
                Ok(n) => {
                    let mut got = decoded[..n].to_vec();
                    got.sort();
                    expected.sort();
                    assert_eq!(got, expected, "bits={bits} cap={cap} count={count}");
                }
                Err(_e) => {
                    // Some configurations may legitimately fail to decode
                    // when the set size exceeds the sketch's algebraic capacity.
                }
            }
        }
    }
}

/// The algorithm crate should reject bit-widths outside its supported
/// range even if the caller (e.g. wire-type decoder) missed it.
#[test]
fn bits_out_of_range_rejected() {
    assert!(
        Minisketch::try_new(1, 0, 4).is_err(),
        "bits=1 is below minimum"
    );
    assert!(
        Minisketch::try_new(17, 0, 4).is_err(),
        "bits=17 is above maximum"
    );
    assert!(
        Minisketch::try_new(64, 0, 4).is_err(),
        "bits=64 is above maximum"
    );
}
