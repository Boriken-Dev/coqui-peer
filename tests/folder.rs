//! `Folder`: a storage in files, which processes share.
#![cfg(feature = "folder")]

mod common;

use std::fs;
use std::io;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

use coqui_peer::storage::{Access, Folder, Storage};
use coqui_peer::{KeyMaterial, TrustStore};

fn key(seed: u8) -> KeyMaterial {
    KeyMaterial::new("example", "PUBLIC KEY", vec![seed; 40]).unwrap()
}

fn names(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = fs::read_dir(directory)
        .expect("readable")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

#[cfg(feature = "storage-rules")]
#[test]
fn a_folder_keeps_the_rules() {
    let directory = tempfile::tempdir().unwrap();
    let next = std::sync::atomic::AtomicUsize::new(0);
    coqui_peer::storage::rules::check(|| {
        let folder = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Folder::at(directory.path().join(folder.to_string()))
    });
}

#[test]
fn a_record_is_the_file_of_its_name_and_nothing_else_is_written() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let folder = Folder::at(directory.path().join("a/b"));
    assert!(folder.read("section/x.pem")?.is_none());
    assert!(folder.take("section/x.pem")?.is_none());
    assert!(folder.list("section")?.is_empty());
    assert!(
        names(directory.path()).is_empty(),
        "reading creates nothing"
    );

    assert!(folder.create("section/x.pem", b"first", Access::OwnerOnly)?);
    assert!(!folder.create("section/x.pem", b"second", Access::Default)?);
    let section = directory.path().join("a/b/section");
    assert_eq!(fs::read(section.join("x.pem"))?, b"first");
    // No temporary file is left behind, whichever way a write ends.
    assert_eq!(names(&section), ["x.pem"]);
    folder.replace("section/x.pem", b"third", Access::Default)?;
    assert_eq!(fs::read(section.join("x.pem"))?, b"third");
    assert_eq!(names(&section), ["x.pem"]);
    assert!(folder.take("section/x.pem")?.is_some());
    assert!(names(&section).is_empty());
    Ok(())
}

#[test]
fn of_concurrent_writers_exactly_one_wins() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let folder = Folder::at(directory.path());
    let start = Arc::new(Barrier::new(8));
    let writers: Vec<_> = (0..8u8)
        .map(|writer| {
            let (folder, start) = (folder.clone(), Arc::clone(&start));
            thread::spawn(move || {
                start.wait();
                folder.create("once", &[writer], Access::Default)
            })
        })
        .collect();
    let wins = writers
        .into_iter()
        .map(|writer| writer.join())
        .filter(|won| matches!(won, Ok(Ok(true))))
        .count();
    assert_eq!(wins, 1);
    assert_eq!(names(directory.path()), ["once"]);
    Ok(())
}

#[test]
fn many_writes_in_one_instant_get_their_own_temporary_files() -> io::Result<()> {
    let directory = tempfile::tempdir()?;
    let folder = Folder::at(directory.path());
    for index in 0..200 {
        assert!(folder.create(&index.to_string(), b"x", Access::Default)?);
    }
    assert_eq!(names(directory.path()).len(), 200);
    Ok(())
}

#[cfg(unix)]
#[test]
fn an_owner_only_record_is_mode_0600() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir()?;
    let folder = Folder::at(directory.path());
    let mode = |name: &str| -> io::Result<u32> {
        Ok(fs::metadata(directory.path().join(name))?
            .permissions()
            .mode()
            & 0o777)
    };
    folder.create("created", b"key", Access::OwnerOnly)?;
    assert_eq!(mode("created")?, 0o600);
    folder.replace("created", b"key", Access::OwnerOnly)?;
    assert_eq!(mode("created")?, 0o600);
    folder.replace("replaced", b"key", Access::OwnerOnly)?;
    assert_eq!(mode("replaced")?, 0o600);
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_read_only_lock_file_still_excludes_other_holders() -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::mpsc::{self, RecvTimeoutError};
    use std::time::Duration;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("accepted.lock");
    let original = fs::File::create(&path)?;
    fs::set_permissions(&path, fs::Permissions::from_mode(0o444))?;

    let folder = Folder::at(directory.path());
    let first = folder.lock("accepted.lock")?.expect("the first lock");
    let start = Barrier::new(2);
    let (acquired, result) = mpsc::channel();
    thread::scope(|scope| -> io::Result<()> {
        scope.spawn(|| {
            start.wait();
            acquired.send(folder.lock("accepted.lock")).unwrap();
        });
        start.wait();
        let while_held = result.recv_timeout(Duration::from_millis(100));
        drop(first);
        assert!(matches!(while_held, Err(RecvTimeoutError::Timeout)));
        assert!(result.recv().unwrap()?.is_some(), "the second lock");
        Ok(())
    })?;

    let kept = fs::metadata(path)?;
    assert_eq!(kept.ino(), original.metadata()?.ino());
    assert_eq!(kept.permissions().mode() & 0o777, 0o444);
    Ok(())
}

#[test]
fn a_folder_of_secrets_reads_what_it_writes() {
    let directory = tempfile::tempdir().unwrap();
    let folder = Folder::at(directory.path()).owner_only();
    assert!(folder.create("key", b"key", Access::Default).unwrap());
    assert_eq!(folder.read("key").unwrap().unwrap()[..], b"key"[..]);
    folder.replace("key", b"new", Access::Default).unwrap();
    assert_eq!(folder.read("key").unwrap().unwrap()[..], b"new"[..]);
}

#[cfg(unix)]
#[test]
fn a_folder_of_secrets_refuses_a_file_open_to_others() -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("key");
    let folder = Folder::at(directory.path());
    let secrets = folder.clone().owner_only();
    fs::write(&path, b"key")?;
    for (mode, readable) in [
        (0o644, false),
        (0o640, false),
        (0o604, false),
        (0o620, false),
        (0o602, false),
        (0o610, false),
        (0o600, true),
        (0o400, true),
    ] {
        fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
        assert!(folder.read("key")?.is_some());
        match secrets.read("key") {
            Ok(record) => assert!(readable && record.is_some(), "{mode:o}"),
            Err(error) => {
                assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
                assert!(!readable, "{mode:o}");
            }
        }
    }
    Ok(())
}

#[test]
fn a_file_where_a_directory_belongs_is_an_error_and_not_a_record() {
    let directory = tempfile::tempdir().unwrap();
    let file = directory.path().join("file");
    fs::write(&file, b"").unwrap();
    let folder = Folder::at(&file);
    for name in ["x", "section/x"] {
        assert!(folder.create(name, b"x", Access::Default).is_err());
        assert!(folder.replace(name, b"x", Access::Default).is_err());
    }
}

#[test]
fn a_directory_in_a_records_place_is_an_error_and_stays() {
    let directory = tempfile::tempdir().unwrap();
    let folder = Folder::at(directory.path());
    fs::create_dir_all(directory.path().join("section/x")).unwrap();
    assert!(folder.read("section/x").is_err());
    assert!(folder.take("section/x").is_err());
    assert_eq!(names(&directory.path().join("section")), ["x"]);
}

#[test]
fn a_temporary_file_a_crash_left_is_no_record() {
    let directory = tempfile::tempdir().unwrap();
    let folder = Folder::at(directory.path());
    let left = "x.pem.4242.1800000000000000000.7.tmp";
    fs::create_dir(directory.path().join("section")).unwrap();
    for name in [left, "x.pem", "7.tmp", "x.1.2.tmp"] {
        fs::write(directory.path().join("section").join(name), b"x").unwrap();
    }
    let mut listed = folder.list("section").unwrap();
    listed.sort();
    assert_eq!(listed, ["7.tmp", "x.1.2.tmp", "x.pem"]);
    let error = folder.read(&format!("section/{left}")).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
}

#[test]
fn a_key_file_a_user_names_is_a_folder_and_a_name() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keys/host.pem");
    let (folder, name) = Folder::of_file(&path).unwrap();
    assert_eq!(folder, Folder::at(directory.path().join("keys")));
    assert_eq!(name, "host.pem");
    folder.create(&name, b"key", Access::OwnerOnly).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"key");

    let here = Folder::of_file("host.pem").unwrap();
    assert_eq!(here, (Folder::at("."), "host.pem".to_owned()));
    for path in ["", "/", "..", "keys/.."] {
        let error = Folder::of_file(path).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path:?}");
    }
}

/// What another process running this test binary does, when a test starts one: see [`start`].
mod another {
    use std::io::{BufRead as _, BufReader, Write as _};
    use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

    use std::sync::Arc;

    use coqui_peer::TrustStore;
    use coqui_peer::storage::{Access, Folder, Storage};

    use super::common::Watched;

    const FOLDER: &str = "COQUI_PEER_TEST_FOLDER";
    const ANSWER: &str = "answer: ";

    /// A process that does what it is told, line by line, on the folder it was given.
    pub struct Process {
        child: Child,
        say: ChildStdin,
        hear: BufReader<ChildStdout>,
    }

    impl Process {
        pub fn start(folder: &std::path::Path) -> Self {
            let mut child = Command::new(std::env::current_exe().unwrap())
                .args(["another::process", "--exact", "--ignored", "--nocapture"])
                .env(FOLDER, folder)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            let say = child.stdin.take().unwrap();
            let hear = BufReader::new(child.stdout.take().unwrap());
            let mut process = Self { child, say, hear };
            assert_eq!(process.ask("ready"), "ready");
            process
        }

        pub fn say(&mut self, what: &str) {
            writeln!(self.say, "{what}").unwrap();
        }

        pub fn hear(&mut self) -> String {
            loop {
                let mut line = String::new();
                assert_ne!(self.hear.read_line(&mut line).unwrap(), 0, "it ended");
                // The test harness writes to the same output, and may leave its line open.
                if let Some((_, answer)) = line.split_once(ANSWER) {
                    return answer.trim_end().to_owned();
                }
            }
        }

        pub fn ask(&mut self, what: &str) -> String {
            self.say(what);
            self.hear()
        }
    }

    impl Drop for Process {
        fn drop(&mut self) {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }

    /// The rounds in which this process creates or takes the record, separated by spaces.
    pub fn win(folder: &Folder, what: &str, rounds: usize) -> String {
        let mut won = Vec::new();
        for round in 0..rounds {
            let name = format!("race/{round}");
            let mine = match what {
                "create" => folder.create(&name, b"x", Access::Default).unwrap(),
                "take" => folder.take(&name).unwrap().is_some(),
                _ => panic!("{what}?"),
            };
            if mine {
                won.push(round.to_string());
            }
        }
        won.join(" ")
    }

    fn done<T>(result: Result<T, coqui_peer::Error>) -> String {
        result.map_or_else(|error| error.to_string(), |_| "done".to_owned())
    }

    #[test]
    #[ignore = "what the other tests start as a process of its own"]
    fn process() {
        let Some(folder) = std::env::var_os(FOLDER).map(Folder::at) else {
            return;
        };
        let store = TrustStore::open(folder.clone());
        for line in std::io::stdin().lines() {
            let line = line.unwrap();
            let words: Vec<&str> = line.split(' ').collect();
            let answer = match words[..] {
                ["ready"] => "ready".to_owned(),
                ["accept", seed] => done(store.accept(&super::key(seed.parse().unwrap()).id())),
                ["remove", seed] => done(store.remove(&super::key(seed.parse().unwrap()).id())),
                // It says when it asks for the lock, and then what came of it.
                ["remove-asking", seed] => {
                    let folder: Arc<dyn Storage> = Arc::new(folder.clone());
                    let asking = Watched::arc(&folder, |operation, _| {
                        if operation == "lock" {
                            println!("{ANSWER}asks");
                        }
                        Ok(())
                    });
                    let id = super::key(seed.parse().unwrap()).id();
                    done(
                        TrustStore::builder()
                            .shared_storage(asking)
                            .build()
                            .unwrap()
                            .remove(&id),
                    )
                }
                [what, rounds] => win(&folder, what, rounds.parse().unwrap()),
                _ => panic!("{line}?"),
            };
            println!("{ANSWER}{answer}");
        }
    }
}

#[test]
fn of_concurrent_processes_one_creates_and_one_takes() {
    const ROUNDS: usize = 100;
    let directory = tempfile::tempdir().unwrap();
    let folder = Folder::at(directory.path());
    let mut other = another::Process::start(directory.path());
    let mut both_won = 0;
    for what in ["create", "take"] {
        other.say(&format!("{what} {ROUNDS}"));
        let mine = another::win(&folder, what, ROUNDS);
        let theirs = other.hear();
        let mut won: Vec<usize> = mine
            .split_whitespace()
            .chain(theirs.split_whitespace())
            .map(|round| round.parse().unwrap())
            .collect();
        won.sort_unstable();
        assert_eq!(won, (0..ROUNDS).collect::<Vec<_>>(), "{what}: one each");
        both_won += usize::from(!mine.is_empty() && !theirs.is_empty());
    }
    assert!(both_won > 0, "the processes never ran at the same time");
}

#[test]
fn a_peer_another_process_removes_does_not_come_back_by_announcing() {
    let directory = tempfile::tempdir().unwrap();
    let folder: Arc<dyn Storage> = Arc::new(Folder::at(directory.path()));
    let (peer, successor) = (key(1), key(2));
    let accepted = format!("accepted/{}.pem", peer.id().hex());
    let (there, arrived) = std::sync::mpsc::channel();
    let (go, wait) = std::sync::mpsc::channel::<()>();
    let wait = std::sync::Mutex::new(wait);
    // Held between reading that the peer is accepted and writing that it has a successor.
    let holding = common::Watched::arc(&folder, move |operation, name| {
        if operation == "replace" && name == accepted {
            let _ = there.send(());
            let _ = wait.lock().unwrap().recv();
        }
        Ok(())
    });
    let store = TrustStore::builder()
        .shared_storage(holding)
        .build()
        .unwrap();
    store.accept_key(&peer).unwrap();
    let mut other = another::Process::start(directory.path());
    thread::scope(|scope| {
        let announced = scope.spawn(|| store.announce_successor(&peer.id(), &successor));
        arrived.recv().unwrap();
        other.say("remove-asking 1");
        let first = other.hear();
        go.send(()).unwrap();
        announced.join().unwrap().unwrap();
        assert_eq!(first, "asks");
    });
    assert_eq!(other.hear(), "done");
    assert!(!store.is_accepted(&peer.id()));
    assert!(store.accepted().unwrap().is_empty());
    assert!(folder.list("accepted").unwrap().is_empty());
    assert!(folder.list("successors").unwrap().is_empty());
}

#[test]
fn a_peer_another_process_accepts_or_removes_is_seen_by_an_open_store() {
    let directory = tempfile::tempdir().unwrap();
    let store = TrustStore::open(Folder::at(directory.path()));
    let mut other = another::Process::start(directory.path());
    let peer = key(1);
    store.record_waiting(&peer, None);
    assert!(!store.is_accepted(&peer.id()));
    assert_eq!(other.ask("accept 1"), "done");
    assert!(store.is_accepted(&peer.id()));
    assert_eq!(store.accepted_key(&peer.id()), Some(peer.clone()));
    assert!(store.waiting().unwrap().is_empty());
    assert_eq!(other.ask("remove 1"), "done");
    assert!(!store.is_accepted(&peer.id()));
    assert!(store.accepted().unwrap().is_empty());
}
