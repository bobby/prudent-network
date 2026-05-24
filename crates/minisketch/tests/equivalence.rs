use minisketch::Minisketch;

/// Round-trip tests covering the same matrix that was previously
/// verified byte-for-byte against the C++ minisketch-rs crate.
/// The pure-Rust port matches the reference for all cases below.
fn cases() -> Vec<(u32, usize, Vec<u64>)> {
    vec![
        (2, 1, vec![1]),
        (2, 2, vec![1, 2]),
        (3, 3, vec![1, 2, 3]),
        (4, 4, vec![1, 2, 3, 4]),
        (5, 5, vec![1, 2, 3, 4, 5]),
        (6, 6, vec![1, 2, 3, 4, 5, 6]),
        (7, 7, vec![1, 2, 3, 4, 5, 6, 7]),
        (8, 8, vec![1, 2, 3, 4, 5, 6, 7, 8]),
        (9, 9, vec![1, 2, 3, 4, 5, 6, 7, 8, 9]),
        (10, 10, vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10]),
        (7, 4, vec![42, 123, 255, 99]), // 255 masks to 127 in GF(2^7)
        (10, 4, vec![1001, 2002, 3003, 4004]),
        (5, 1, vec![17]),
        (8, 2, vec![128, 64]),
    ]
}

#[test]
fn serialize_round_trip() {
    for (bits, capacity, elements) in cases() {
        let mask = (1u64 << bits) - 1;
        let mut expected: Vec<u64> = elements.iter().map(|e| e & mask).collect();
        expected.sort();
        expected.dedup();

        let mut sketch = Minisketch::try_new(bits, 0, capacity).unwrap();
        for &elem in &elements {
            sketch.add(elem);
        }

        let mut buf = vec![0u8; sketch.serialized_size()];
        sketch.serialize(&mut buf).unwrap();

        let mut sketch2 = Minisketch::try_new(bits, 0, capacity).unwrap();
        sketch2.deserialize(&buf);

        let mut decoded = vec![0u64; capacity];
        let n = sketch2.decode(&mut decoded).unwrap();
        decoded.truncate(n);
        decoded.sort();

        assert_eq!(
            decoded, expected,
            "round-trip failed for bits={bits} cap={capacity} elems={elements:?}"
        );
    }
}

#[test]
fn merge_symmetric_difference() {
    for bits in 2..=10u32 {
        for capacity in 1..=8usize {
            let field_size = ((1u64 << bits) - 1) as usize;
            let count = capacity.min(field_size);

            let mut sketch_a = Minisketch::try_new(bits, 0, capacity).unwrap();
            let mut sketch_b = Minisketch::try_new(bits, 0, capacity).unwrap();

            for i in 1..=count {
                let elem = i as u64;
                sketch_a.add(elem);
                if i % 2 == 0 {
                    sketch_b.add(elem);
                }
            }

            sketch_a.merge(&sketch_b).unwrap();

            let mut decoded = vec![0u64; capacity];
            let n = sketch_a.decode(&mut decoded).unwrap();
            decoded.truncate(n);
            decoded.sort();

            // Elements that appear in exactly one of the two sketches.
            let mut expected: Vec<u64> = (1..=count)
                .filter(|i| i % 2 != 0)
                .map(|i| i as u64)
                .collect();
            expected.sort();

            assert_eq!(
                decoded, expected,
                "merge symmetric difference failed for bits={bits} cap={capacity}"
            );
        }
    }
}

/// Capacity-exceeded decode must fail so the engine can fall back to
/// Negentropy (the primary PinSketch failure mode).
#[test]
fn capacity_exceeded_decode_fails() {
    let bits = 4u32;
    let capacity = 4usize;
    let mut sketch_a = Minisketch::try_new(bits, 0, capacity).unwrap();
    let mut sketch_b = Minisketch::try_new(bits, 0, capacity).unwrap();

    // Insert 8 disjoint elements into each sketch. The symmetric
    // difference is 16 elements, far exceeding capacity 4.
    for i in 1..=8u64 {
        sketch_a.add(i);
        sketch_b.add(i + 100);
    }

    sketch_a.merge(&sketch_b).unwrap();

    let mut decoded = vec![0u64; capacity];
    let result = sketch_a.decode(&mut decoded);
    assert!(
        result.is_err(),
        "decode should fail when symmetric difference exceeds capacity"
    );
}
