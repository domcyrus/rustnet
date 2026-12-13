//! BPF task-file iterator for sockets that predate RustNet startup.

use super::{TASK_COMM_LEN, decode_comm};
use crate::SocketOwner;
use crate::linux::process::StartupSocketOwners;
use anyhow::{Context, Result, ensure};
use libbpf_rs::{Iter, IterOpts, MapCore, MapFlags, MapHandle, ObjectBuilder, OpenObject};
use std::collections::HashMap;
use std::io::Read;
use std::sync::Mutex;

const OWNER_RECORD_SIZE: usize = 48;
const READ_BUFFER_SIZE: usize = 8 * 1024;

fn open_task_file() -> Result<OpenObject> {
    ObjectBuilder::default()
        .name("socket_tracker_task_file_bpf")?
        .open_memory(include_bytes!(concat!(
            env!("OUT_DIR"),
            "/socket_tracker_task_file.bpf.o"
        )))
        .context("open task-file iterator BPF object")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Identity {
    pid: u32,
    start_boottime: u64,
    exec_id: u64,
}

pub(in crate::linux) struct StartupVerifier {
    link: libbpf_rs::Link,
    // Each link has a private filter. Hold it across the entire scan so
    // a concurrent lookup cannot hide a second owner by changing the inode.
    target: Mutex<MapHandle>,
    identities: HashMap<u64, Identity>,
}

impl StartupVerifier {
    pub(in crate::linux) fn matches(&self, inode: u64, pid: u32) -> bool {
        let Some(old) = self.identities.get(&inode) else {
            return false;
        };
        if old.pid != pid || old.start_boottime == 0 || old.exec_id == 0 {
            return false;
        }
        let Ok(target) = self.target.lock() else {
            return false;
        };
        if target
            .update(&0_u32.to_ne_bytes(), &inode.to_ne_bytes(), MapFlags::ANY)
            .is_err()
        {
            return false;
        }
        let Ok(mut iter) = Iter::new(&self.link) else {
            return false;
        };
        verify_owner(&mut iter, inode, *old).unwrap_or(false)
    }
}

fn verify_owner(reader: &mut impl Read, inode: u64, expected: Identity) -> Result<bool> {
    let mut found = false;
    read_records(reader, |record| {
        if u64::from_ne_bytes(record[..8].try_into().unwrap()) == inode {
            ensure!(identity(record) == expected, "changed or shared socket");
            found = true;
        }
        Ok(())
    })?;
    Ok(found)
}

fn identity(record: &[u8; OWNER_RECORD_SIZE]) -> Identity {
    Identity {
        pid: u32::from_ne_bytes(record[8..12].try_into().unwrap()),
        start_boottime: u64::from_ne_bytes(record[32..40].try_into().unwrap()),
        exec_id: u64::from_ne_bytes(record[40..48].try_into().unwrap()),
    }
}

pub(in crate::linux) fn snapshot_task_file_owners() -> Result<(StartupSocketOwners, StartupVerifier)>
{
    let object = open_task_file()?
        .load()
        .context("load task-file iterator BPF object")?;
    let map = object
        .maps()
        .find(|map| map.name() == "target_inode")
        .context("missing task-file inode filter")?;
    let target = Mutex::new(MapHandle::try_from(&map)?);
    let link = object
        .progs_mut()
        .find(|program| program.name() == "snapshot_task_file_owners")
        .context("missing task-file iterator program")?
        .attach_iter_with_opts(IterOpts::None)
        .context("attach task-file iterator")?;
    let mut iter = Iter::new(&link).context("create task-file iterator reader")?;

    let (owners, identities) = read_owner_records(&mut iter)?;
    Ok((
        owners,
        StartupVerifier {
            link,
            target,
            identities,
        },
    ))
}

fn read_owner_records(
    reader: &mut impl Read,
) -> Result<(StartupSocketOwners, HashMap<u64, Identity>)> {
    let mut owners = StartupSocketOwners::default();
    let mut identities = HashMap::new();
    read_records(reader, |record| {
        if let Some((inode, owner)) = decode_owner_record(record) {
            owners.insert(inode, owner);
            identities.insert(inode, identity(record));
        }
        Ok(())
    })?;
    Ok((owners, identities))
}

fn read_records(
    reader: &mut impl Read,
    mut visit: impl FnMut(&[u8; OWNER_RECORD_SIZE]) -> Result<()>,
) -> Result<()> {
    let mut pending = 0;
    let mut buffer = [0_u8; READ_BUFFER_SIZE];

    loop {
        let bytes_read = reader
            .read(&mut buffer[pending..])
            .context("read task-file iterator records")?;
        if bytes_read == 0 {
            break;
        }

        // Decode in place. Carry only the final partial record across reads.
        let len = pending + bytes_read;
        let (records, remainder) = buffer[..len].as_chunks::<OWNER_RECORD_SIZE>();
        for record in records {
            visit(record)?;
        }
        pending = remainder.len();
        buffer.copy_within(len - pending..len, 0);
    }

    ensure!(
        pending == 0,
        "task-file iterator returned a truncated owner record"
    );
    Ok(())
}

fn decode_owner_record(record: &[u8]) -> Option<(u64, SocketOwner)> {
    if record.len() != OWNER_RECORD_SIZE {
        return None;
    }

    let inode = u64::from_ne_bytes(record[0..8].try_into().ok()?);
    let tgid = u32::from_ne_bytes(record[8..12].try_into().ok()?);
    let uid = u32::from_ne_bytes(record[12..16].try_into().ok()?);
    let comm = decode_comm(&record[16..16 + TASK_COMM_LEN]);

    if inode == 0 || tgid == 0 || comm.is_empty() {
        return None;
    }

    Some((inode, SocketOwner::new(tgid, comm, Some(uid))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;
    use std::net::TcpListener;
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    use std::process::{Command, Stdio};

    #[test]
    fn embedded_task_file_object_has_the_expected_iterator() {
        let object = open_task_file().unwrap();
        let mut programs = object.progs();
        let program = programs.next().unwrap();
        assert_eq!(program.name(), "snapshot_task_file_owners");
        assert_eq!(program.section(), "iter/task_file");
        assert!(program.autoload());
        assert!(programs.next().is_none());
    }

    fn record(inode: u64, tgid: u32, uid: u32, comm: &str) -> [u8; OWNER_RECORD_SIZE] {
        let mut bytes = [0_u8; OWNER_RECORD_SIZE];
        bytes[0..8].copy_from_slice(&inode.to_ne_bytes());
        bytes[8..12].copy_from_slice(&tgid.to_ne_bytes());
        bytes[12..16].copy_from_slice(&uid.to_ne_bytes());
        let comm = comm.as_bytes();
        let len = comm.len().min(TASK_COMM_LEN - 1);
        bytes[16..16 + len].copy_from_slice(&comm[..len]);
        bytes
    }

    #[test]
    fn decodes_binary_owner_record() {
        let bytes = record(123, 456, 789, "nordvpnd");
        let (inode, owner) = decode_owner_record(&bytes).expect("record must decode");

        assert_eq!(inode, 123);
        assert_eq!(owner, SocketOwner::new(456, "nordvpnd", Some(789)));
    }

    #[test]
    fn startup_path_requires_the_same_socket_process_and_exec_generation() {
        let mut original = record(123, 456, 789, "worker");
        original[32..40].copy_from_slice(&100_u64.to_ne_bytes());
        original[40..48].copy_from_slice(&3_u64.to_ne_bytes());
        let expected = identity(&original);
        let matches =
            |bytes: &[u8]| verify_owner(&mut Cursor::new(bytes), 123, expected).unwrap_or(false);
        assert!(matches(&original));
        assert!(matches(&[original, original].concat()));
        assert!(!matches(&[]));
        assert!(!matches(&original[..OWNER_RECORD_SIZE - 1]));
        // Same comm in all cases. Change only the inode, TGID, birth
        // timestamp (recycled PID), or exec generation (inherited fd).
        for offset in [0, 8, 32, 40] {
            let mut changed = original;
            changed[offset] ^= 1;
            assert!(!matches(&changed));
        }
        let mut shared = original;
        shared[8] ^= 1;
        assert!(!matches(&[original, shared].concat()));
    }

    #[test]
    fn reads_records_split_across_io_boundaries() {
        struct SplitReader {
            bytes: Cursor<Vec<u8>>,
            chunk_size: usize,
        }

        impl Read for SplitReader {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let len = buf.len().min(self.chunk_size);
                self.bytes.read(&mut buf[..len])
            }
        }

        let bytes = [record(1, 10, 100, "one"), record(2, 20, 200, "two")].concat();
        let mut reader = SplitReader {
            bytes: Cursor::new(bytes),
            chunk_size: 7,
        };

        let (owners, _) = read_owner_records(&mut reader).expect("records must decode");
        assert_eq!(owners.len(), 2);
    }

    #[test]
    fn rejects_truncated_stream() {
        let mut bytes = record(1, 10, 100, "one").to_vec();
        bytes.pop();

        let error = read_owner_records(&mut Cursor::new(bytes)).unwrap_err();
        assert!(error.to_string().contains("truncated owner record"));
    }

    #[test]
    #[ignore = "requires CAP_BPF, CAP_PERFMON, and a kernel with task-file iterators"]
    fn kernel_iterator_reports_current_process_socket() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener must bind");
        let other = TcpListener::bind("127.0.0.1:0").unwrap();
        let fd = std::fs::File::from(OwnedFd::from(listener));
        let other = std::fs::File::from(OwnedFd::from(other));
        let inode = fd.metadata().unwrap().ino();
        let other_inode = other.metadata().unwrap().ino();
        let pid = std::process::id();

        let (owners, verifier) = snapshot_task_file_owners().expect("task-file iterator must load");
        assert_eq!(owners.get(inode).unwrap().pid, pid);
        assert_eq!(owners.get(other_inode).unwrap().pid, pid);
        assert!(verifier.matches(inode, pid));
        let mut filtered = Iter::new(&verifier.link).unwrap();
        let (only, _) = read_owner_records(&mut filtered).unwrap();
        assert_eq!(only.len(), 1);
        assert_eq!(only.get(inode).unwrap().pid, pid);

        // A new holder after startup must invalidate the original ownership,
        // even if the original process is visited first.
        let mut child = Command::new("sleep")
            .arg("30")
            .stdin(Stdio::from(fd.try_clone().unwrap()))
            .spawn()
            .unwrap();
        let shared = verifier.matches(inode, pid);
        let unrelated = verifier.matches(other_inode, pid);
        child.kill().unwrap();
        child.wait().unwrap();
        assert!(!shared);
        assert!(unrelated);
        assert!(verifier.matches(inode, pid));
        drop(fd);
        assert!(!verifier.matches(inode, pid));
    }
}
