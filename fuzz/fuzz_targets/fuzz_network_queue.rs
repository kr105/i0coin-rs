#![no_main]

use libfuzzer_sys::fuzz_target;

use i0coin_core::network::NetworkQueue;

fuzz_target!(|data: &[u8]| {
    let mut queue = NetworkQueue::new();

    // Feed data in varying chunk sizes to exercise streaming reassembly.
    // Use byte values from the input itself to determine chunk boundaries
    let mut offset = 0;
    let mut chunk_idx = 0;
    while offset < data.len() {
        // Derive chunk size from the data to get deterministic but varied splits
        let chunk_size = if chunk_idx < data.len() {
            // Use data bytes to pick chunk sizes between 1 and 256
            (data[chunk_idx % data.len()] as usize).max(1)
        } else {
            data.len() - offset
        };
        let end = (offset + chunk_size).min(data.len());
        if queue.process_incoming_data(&data[offset..end]).is_err() {
            return;
        }
        // Drain any complete messages between chunks
        while queue.get_next_message().is_some() {}
        offset = end;
        chunk_idx += 1;
    }

    // Drain remaining messages
    while queue.get_next_message().is_some() {}
});
