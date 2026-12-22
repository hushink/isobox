//! Directory enumeration buffer filtering/merging helpers (pure, host-tested).

use alloc::vec::Vec;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryLayout {
    pub name_len_offset: usize,
    pub name_offset: usize,
}

pub fn layout_for_class(class: u32) -> Option<EntryLayout> {
    match class {
        1 => Some(EntryLayout { name_len_offset: 60, name_offset: 64 }),
        2 => Some(EntryLayout { name_len_offset: 60, name_offset: 68 }),
        3 => Some(EntryLayout { name_len_offset: 60, name_offset: 94 }),
        12 => Some(EntryLayout { name_len_offset: 8, name_offset: 12 }),
        37 => Some(EntryLayout { name_len_offset: 60, name_offset: 104 }),
        38 => Some(EntryLayout { name_len_offset: 60, name_offset: 80 }),
        60 => Some(EntryLayout { name_len_offset: 60, name_offset: 88 }),
        _ => None,
    }
}

fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let end = off.checked_add(4)?;
    let bytes: [u8; 4] = buf.get(off..end)?.try_into().ok()?;
    Some(u32::from_le_bytes(bytes))
}

fn read_name(raw: &[u8], layout: EntryLayout) -> Option<Vec<u16>> {
    if raw.len() < layout.name_offset {
        return None;
    }
    let len = read_u32(raw, layout.name_len_offset)? as usize;
    if !len.is_multiple_of(2) {
        return None;
    }
    let end = layout.name_offset.checked_add(len)?;
    if end > raw.len() {
        return None;
    }
    let mut out = Vec::with_capacity(len / 2);
    for chunk in raw[layout.name_offset..end].chunks_exact(2) {
        out.push(u16::from_le_bytes([chunk[0], chunk[1]]));
    }
    Some(out)
}

pub fn entry_name(entry: &[u8], class: u32) -> Option<Vec<u16>> {
    let layout = layout_for_class(class)?;
    read_name(entry, layout)
}

fn parse_entries(buf: &[u8], layout: EntryLayout) -> Option<Vec<(Vec<u8>, Vec<u16>)>> {
    let mut out = Vec::new();
    let mut offset = 0usize;
    while offset < buf.len() {
        if buf.len() - offset < layout.name_offset {
            return None;
        }
        let next = read_u32(buf, offset)? as usize;
        let name_len = read_u32(buf, offset + layout.name_len_offset)? as usize;
        if !name_len.is_multiple_of(2) {
            return None;
        }
        let content_len = layout.name_offset.checked_add(name_len)?;
        if content_len > buf.len() - offset {
            return None;
        }
        let raw = &buf[offset..offset + content_len];
        let name = read_name(raw, layout)?;
        out.push((raw.to_vec(), name));
        if next == 0 {
            break;
        }
        if next < content_len {
            return None;
        }
        let new_offset = offset.checked_add(next)?;
        if new_offset >= buf.len() {
            return None;
        }
        offset = new_offset;
    }
    Some(out)
}

pub fn split_directory_buffer(buf: &[u8], class: u32) -> Option<Vec<Vec<u8>>> {
    let layout = layout_for_class(class)?;
    let entries = parse_entries(buf, layout)?;
    Some(entries.into_iter().map(|(raw, _)| raw).collect())
}

fn fold(c: u16) -> u16 {
    if (b'a' as u16..=b'z' as u16).contains(&c) {
        c - (b'a' as u16) + (b'A' as u16)
    } else {
        c
    }
}

fn name_eq_ci(a: &[u16], b: &[u16]) -> bool {
    a.len() == b.len() && a.iter().zip(b.iter()).all(|(&x, &y)| fold(x) == fold(y))
}

pub fn names_eq_ci(a: &[u16], b: &[u16]) -> bool {
    name_eq_ci(a, b)
}

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeResult {
    pub used: usize,
    pub consumed_pending: usize,
    pub has_entries: bool,
}

pub fn merge_directory_buffer(
    class: u32,
    buffer: &mut [u8],
    used: usize,
    tombstones: &[Vec<u16>],
    pending: &mut Vec<Vec<u8>>,
) -> Option<MergeResult> {
    let layout = layout_for_class(class)?;
    if used > buffer.len() {
        return None;
    }
    let host = parse_entries(&buffer[..used], layout)?;
    let capacity = buffer.len();
    let mut final_entries: Vec<Vec<u8>> = Vec::new();
    let mut host_names: Vec<Vec<u16>> = Vec::new();
    for (raw, name) in host {
        if tombstones.iter().any(|t| name_eq_ci(t, &name)) {
            continue;
        }
        host_names.push(name);
        final_entries.push(raw);
    }
    let mut total = 0usize;
    let mut last_len: Option<usize> = None;
    for entry in &final_entries {
        let len = entry.len();
        total = match last_len {
            None => len,
            Some(prev) => total - prev + align8(prev) + len,
        };
        last_len = Some(len);
    }
    if total > capacity {
        return None;
    }

    let mut consumed = 0usize;
    let mut injected_names: Vec<Vec<u16>> = Vec::new();
    for entry in pending.iter() {
        let Some(name) = read_name(entry, layout) else {
            consumed += 1;
            continue;
        };
        if name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16] {
            consumed += 1;
            continue;
        }
        let Some(content_len) = layout.name_offset.checked_add(name.len() * 2) else {
            consumed += 1;
            continue;
        };
        if entry.len() < content_len {
            consumed += 1;
            continue;
        }
        if host_names.iter().any(|h| name_eq_ci(h, &name))
            || injected_names.iter().any(|h| name_eq_ci(h, &name))
        {
            consumed += 1;
            continue;
        }
        if content_len > capacity {
            consumed += 1;
            continue;
        }
        let candidate = match last_len {
            None => content_len,
            Some(prev) => total - prev + align8(prev) + content_len,
        };
        if candidate > capacity {
            break;
        }
        final_entries.push(entry[..content_len].to_vec());
        injected_names.push(name);
        total = candidate;
        last_len = Some(content_len);
        consumed += 1;
    }
    if consumed > 0 {
        pending.drain(..consumed);
    }

    let mut pos = 0usize;
    let count = final_entries.len();
    for (i, raw) in final_entries.iter().enumerate() {
        let content_len = raw.len();
        let (next, span) = if i + 1 < count {
            let aligned = align8(content_len);
            (aligned, aligned)
        } else {
            (0, content_len)
        };
        if pos + span > capacity {
            return None;
        }
        for byte in &mut buffer[pos..pos + span] {
            *byte = 0;
        }
        buffer[pos..pos + content_len].copy_from_slice(raw);
        buffer[pos..pos + 4].copy_from_slice(&(next as u32).to_le_bytes());
        pos += span;
    }
    Some(MergeResult {
        used: pos,
        consumed_pending: consumed,
        has_entries: count > 0,
    })
}

pub fn merge_single_entry(
    class: u32,
    buffer: &mut [u8],
    used: usize,
    tombstones: &[Vec<u16>],
    pending: &mut Vec<Vec<u8>>,
    backlog: &mut Vec<Vec<u8>>,
) -> Option<MergeResult> {
    let layout = layout_for_class(class)?;
    if used > buffer.len() {
        return None;
    }
    let host = parse_entries(&buffer[..used], layout)?;
    for (raw, name) in host {
        if tombstones.iter().any(|t| name_eq_ci(t, &name)) {
            continue;
        }
        backlog.push(raw);
    }
    let mut selected = if backlog.is_empty() {
        None
    } else {
        Some(backlog.remove(0))
    };
    let mut consumed = 0usize;
    if selected.is_none() {
        while !pending.is_empty() {
            let entry = pending.remove(0);
            let Some(name) = read_name(&entry, layout) else {
                consumed += 1;
                continue;
            };
            if name == [b'.' as u16] || name == [b'.' as u16, b'.' as u16] {
                consumed += 1;
                continue;
            }
            let Some(content_len) = layout.name_offset.checked_add(name.len() * 2) else {
                consumed += 1;
                continue;
            };
            if entry.len() < content_len || content_len > buffer.len() {
                consumed += 1;
                continue;
            }
            selected = Some(entry[..content_len].to_vec());
            consumed += 1;
            break;
        }
    }
    let Some(raw) = selected else {
        return Some(MergeResult {
            used: 0,
            consumed_pending: consumed,
            has_entries: false,
        });
    };
    let content_len = raw.len();
    if content_len > buffer.len() {
        return None;
    }
    for byte in &mut buffer[..content_len] {
        *byte = 0;
    }
    buffer[..content_len].copy_from_slice(&raw);
    buffer[..4].copy_from_slice(&0u32.to_le_bytes());
    Some(MergeResult {
        used: content_len,
        consumed_pending: consumed,
        has_entries: true,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().collect()
    }

    fn text(v: &[u16]) -> String {
        String::from_utf16(v).unwrap()
    }

    fn make_entry(class: u32, name: &str) -> Vec<u8> {
        let layout = layout_for_class(class). expect("supported class");
        let units = w(name);
        let mut e = vec![0u8; layout.name_offset + units.len() * 2];
        e[layout.name_len_offset..layout.name_len_offset + 4]
            .copy_from_slice(&((units.len() * 2) as u32).to_le_bytes());
        for (i, u) in units.iter().enumerate() {
            let off = layout.name_offset + i * 2;
            e[off..off + 2].copy_from_slice(&u.to_le_bytes());
        }
        e
    }

    fn align8(n: usize) -> usize {
        (n + 7) & !7
    }

    fn make_buffer(class: u32, names: &[&str]) -> Vec<u8> {
        let layout = layout_for_class(class).expect("supported class");
        let mut out = Vec::new();
        for (i, name) in names.iter().enumerate() {
            let entry = make_entry(class, name);
            let start = out.len();
            out.extend_from_slice(&entry);
            if i + 1 < names.len() {
                let aligned = align8(entry.len());
                out[start..start + 4].copy_from_slice(&(aligned as u32).to_le_bytes());
                out.resize(start + aligned, 0);
            } else {
                out[start..start + 4].copy_from_slice(&0u32.to_le_bytes());
            }
        }
        let _ = layout;
        out
    }

    fn names_in_buffer(buf: &[u8], class: u32) -> Vec<String> {
        split_directory_buffer(buf, class)
            .unwrap()
            .into_iter()
            .map(|e| text(&entry_name(&e, class).unwrap()))
            .collect()
    }

    #[test]
    fn resolves_layouts_and_parses_entries() {
        let cases = [
            (1u32, 60usize, 64usize),
            (2, 60, 68),
            (3, 60, 94),
            (12, 8, 12),
            (37, 60, 104),
            (38, 60, 80),
            (60, 60, 88),
        ];
        for (class, len_off, name_off) in cases {
            let layout = layout_for_class(class).unwrap();
            assert_eq!(layout.name_len_offset, len_off);
            assert_eq!(layout.name_offset, name_off);
        }
        assert!(layout_for_class(99).is_none());

        let entry = make_entry(3, "hello.txt");
        assert_eq!(text(&entry_name(&entry, 3).unwrap()), "hello.txt");
        let buf = make_buffer(3, &["a.txt", "bb.txt"]);
        assert_eq!(names_in_buffer(&buf, 3), ["a.txt", "bb.txt"]);
        assert!(split_directory_buffer(&buf, 3).unwrap().len() == 2);
    }

    #[test]
    fn merges_filters_tombstones_and_injects_virtual() {
        let class = 3;
        let mut buf = make_buffer(class, &["a.txt", "gone.txt", "b.txt"]);
        let tombstones = vec![w("GONE.TXT")];
        let mut pending = vec![
            make_entry(class, "gone.txt"),
            make_entry(class, "new.txt"),
            make_entry(class, "a.txt"),
        ];
        let capacity = buf.len() + 256;
        buf.resize(capacity, 0);
        let result = merge_directory_buffer(
            class,
            &mut buf,
            make_buffer(class, &["a.txt", "gone.txt", "b.txt"]).len(),
            &tombstones,
            &mut pending,
        )
        .unwrap();
        assert_eq!(result.consumed_pending, 3);
        assert!(result.has_entries);
        assert!(pending.is_empty());
        assert_eq!(
            names_in_buffer(&buf[..result.used], class),
            ["a.txt", "b.txt", "gone.txt", "new.txt"]
        );
    }

    #[test]
    fn injects_pending_when_host_batch_empty() {
        let class = 3;
        let mut buf = vec![0u8; 512];
        let mut pending = vec![make_entry(class, "virt.txt")];
        let result =
            merge_directory_buffer(class, &mut buf, 0, &[], &mut pending).unwrap();
        assert_eq!(result.used, make_entry(class, "virt.txt").len());
        assert_eq!(result.consumed_pending, 1);
        assert!(result.has_entries);
        assert!(pending.is_empty());
        assert_eq!(names_in_buffer(&buf[..result.used], class), ["virt.txt"]);
    }

    #[test]
    fn leaves_pending_for_followup_query_when_buffer_full() {
        let class = 3;
        let host = make_buffer(class, &["a.txt"]);
        let p1 = make_entry(class, "bb.txt");
        let p2 = make_entry(class, "ccc.txt");
        let capacity = align8(host.len()) + p1.len();
        let mut buf = vec![0u8; capacity];
        buf[..host.len()].copy_from_slice(&host);
        let mut pending = vec![p1.clone(), p2.clone()];
        let r1 = merge_directory_buffer(class, &mut buf, host.len(), &[], &mut pending).unwrap();
        assert_eq!(r1.consumed_pending, 1);
        assert_eq!(pending.len(), 1);
        assert_eq!(names_in_buffer(&buf[..r1.used], class), ["a.txt", "bb.txt"]);

        let mut empty_buf = vec![0u8; p2.len()];
        let r2 = merge_directory_buffer(class, &mut empty_buf, 0, &[], &mut pending).unwrap();
        assert_eq!(r2.consumed_pending, 1);
        assert!(pending.is_empty());
        assert_eq!(names_in_buffer(&empty_buf[..r2.used], class), ["ccc.txt"]);
    }

    #[test]
    fn filtered_empty_host_batch_reports_no_entries() {
        let class = 3;
        let host = make_buffer(class, &["gone.txt"]);
        let mut buf = vec![0u8; 256];
        buf[..host.len()].copy_from_slice(&host);
        let mut pending = Vec::new();
        let r = merge_directory_buffer(
            class,
            &mut buf,
            host.len(),
            &[w("gone.txt")],
            &mut pending,
        )
        .unwrap();
        assert_eq!(r.used, 0);
        assert_eq!(r.consumed_pending, 0);
        assert!(!r.has_entries);
    }

    #[test]
    fn rejects_unsupported_or_malformed_buffers_without_mutation() {
        let class = 3;
        let mut buf = vec![0xAAu8; 256];
        let mut pending = vec![make_entry(class, "x.txt")];
        assert!(merge_directory_buffer(99, &mut buf, 0, &[], &mut pending).is_none());
        assert!(merge_directory_buffer(class, &mut buf, 300, &[], &mut pending).is_none());
        assert_eq!(pending.len(), 1);

        let mut bad = make_buffer(class, &["a.txt"]);
        bad[0..4].copy_from_slice(&1000u32.to_le_bytes());
        let mut dst = vec![0x55u8; 256];
        let before = dst.clone();
        assert!(merge_directory_buffer(class, &mut dst, bad.len(), &[], &mut pending).is_none());
        assert_eq!(dst, before);
        let _ = bad;
    }

    #[test]
    fn works_with_names_and_id_both_classes() {
        for class in [12u32, 37, 38, 60] {
            let mut host = make_buffer(class, &["host.txt"]);
            let used = host.len();
            host.resize(used + 256, 0);
            let mut pending = vec![make_entry(class, "virt.txt")];
            let r = merge_directory_buffer(class, &mut host, used, &[], &mut pending).unwrap();
            assert_eq!(names_in_buffer(&host[..r.used], class), ["host.txt", "virt.txt"]);
        }
    }

    #[test]
    fn single_entry_passes_host_and_defers_injected_entries() {
        let class = 3;
        let host = make_buffer(class, &["a.txt"]);
        let mut buf = vec![0u8; 4096];
        buf[..host.len()].copy_from_slice(&host);
        let mut pending = vec![make_entry(class, "b.txt")];
        let mut backlog = Vec::new();
        let r = merge_single_entry(
            class,
            &mut buf,
            host.len(),
            &[],
            &mut pending,
            &mut backlog,
        )
        .unwrap();
        assert_eq!(r.consumed_pending, 0);
        assert_eq!(r.used, make_entry(class, "a.txt").len());
        assert!(r.has_entries);
        assert_eq!(names_in_buffer(&buf[..r.used], class), ["a.txt"]);
        assert_eq!(pending.len(), 1);
        assert!(backlog.is_empty());
    }

    #[test]
    fn single_entry_filters_tombstones_and_emits_pending() {
        let class = 3;
        let host = make_buffer(class, &["gone.txt"]);
        let mut buf = vec![0u8; 4096];
        buf[..host.len()].copy_from_slice(&host);
        let mut pending = vec![make_entry(class, "new.txt")];
        let mut backlog = Vec::new();
        let r = merge_single_entry(
            class,
            &mut buf,
            host.len(),
            &[w("gone.txt")],
            &mut pending,
            &mut backlog,
        )
        .unwrap();
        assert_eq!(r.consumed_pending, 1);
        assert!(r.has_entries);
        assert_eq!(names_in_buffer(&buf[..r.used], class), ["new.txt"]);
        assert!(pending.is_empty());
    }

    #[test]
    fn single_entry_drains_pending_after_host_no_more_files() {
        let class = 3;
        let p1 = make_entry(class, "p1.txt");
        let p2 = make_entry(class, "p2.txt");
        let mut pending = vec![p1.clone(), p2.clone()];
        let mut backlog = Vec::new();
        let mut buf = vec![0u8; 512];
        let r1 = merge_single_entry(class, &mut buf, 0, &[], &mut pending, &mut backlog).unwrap();
        assert_eq!(r1.consumed_pending, 1);
        assert_eq!(names_in_buffer(&buf[..r1.used], class), ["p1.txt"]);
        let mut buf2 = vec![0u8; 512];
        let r2 = merge_single_entry(class, &mut buf2, 0, &[], &mut pending, &mut backlog).unwrap();
        assert_eq!(r2.consumed_pending, 1);
        assert_eq!(names_in_buffer(&buf2[..r2.used], class), ["p2.txt"]);
        let mut buf3 = vec![0u8; 512];
        let r3 = merge_single_entry(class, &mut buf3, 0, &[], &mut pending, &mut backlog).unwrap();
        assert_eq!(r3.consumed_pending, 0);
        assert!(!r3.has_entries);
        assert_eq!(r3.used, 0);
    }

    #[test]
    fn single_entry_backlog_returns_extra_host_entries_across_calls() {
        let class = 3;
        let host = make_buffer(class, &["a.txt", "b.txt"]);
        let mut buf = vec![0u8; 4096];
        buf[..host.len()].copy_from_slice(&host);
        let mut pending = Vec::new();
        let mut backlog = Vec::new();
        let r1 = merge_single_entry(
            class,
            &mut buf,
            host.len(),
            &[],
            &mut pending,
            &mut backlog,
        )
        .unwrap();
        assert_eq!(names_in_buffer(&buf[..r1.used], class), ["a.txt"]);
        assert_eq!(backlog.len(), 1);
        let mut buf2 = vec![0u8; 4096];
        let r2 = merge_single_entry(
            class,
            &mut buf2,
            0,
            &[],
            &mut pending,
            &mut backlog,
        )
        .unwrap();
        assert_eq!(names_in_buffer(&buf2[..r2.used], class), ["b.txt"]);
        assert!(backlog.is_empty());
    }
}
