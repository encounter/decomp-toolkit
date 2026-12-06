use std::io;

use typed_path::Utf8UnixPath;

use super::{Vfs, VfsError, VfsFile, VfsFileType, VfsMetadata, VfsResult, WindowedFile};
use crate::util::u8_arc::{U8NodeKind, U8View};

#[derive(Clone)]
pub struct U8Fs {
    file: Box<dyn VfsFile>,
}

impl U8Fs {
    pub fn new(file: Box<dyn VfsFile>) -> io::Result<Self> { Ok(Self { file }) }

    fn view(&mut self) -> io::Result<U8View<'_>> {
        let data = self.file.map()?;
        U8View::new(data).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
    }
}

impl Vfs for U8Fs {
    fn open(&mut self, path: &Utf8UnixPath) -> VfsResult<Box<dyn VfsFile>> {
        let view = self.view()?;
        match view.find(path) {
            Some((_, node)) => match node.kind() {
                U8NodeKind::File => {
                    let offset = node.offset() as u64;
                    let len = node.length() as u64;
                    let file = WindowedFile::new(self.file.clone(), offset, len)?;
                    Ok(Box::new(file))
                }
                U8NodeKind::Directory => Err(VfsError::IsADirectory),
                U8NodeKind::Invalid => Err(VfsError::from("U8: Invalid node kind")),
            },
            None => Err(VfsError::NotFound),
        }
    }

    fn exists(&mut self, path: &Utf8UnixPath) -> VfsResult<bool> {
        let view = self.view()?;
        Ok(view.find(path).is_some())
    }

    fn read_dir(&mut self, path: &Utf8UnixPath) -> VfsResult<Vec<String>> {
        let view = self.view()?;
        match view.find(path) {
            Some((idx, node)) => match node.kind() {
                U8NodeKind::File => Err(VfsError::NotADirectory),
                U8NodeKind::Directory => {
                    let mut entries = Vec::new();
                    let mut idx = idx + 1;
                    let end = node.length() as usize;
                    while idx < end {
                        let child = view.nodes.get(idx).copied().ok_or(VfsError::NotFound)?;
                        entries.push(view.get_name(child)?.to_string());
                        if child.is_dir() {
                            idx = child.length() as usize;
                        } else {
                            idx += 1;
                        }
                    }
                    Ok(entries)
                }
                U8NodeKind::Invalid => Err(VfsError::from("U8: Invalid node kind")),
            },
            None => Err(VfsError::NotFound),
        }
    }

    fn metadata(&mut self, path: &Utf8UnixPath) -> VfsResult<VfsMetadata> {
        let metdata = self.file.metadata()?;
        let view = self.view()?;
        match view.find(path) {
            Some((_, node)) => match node.kind() {
                U8NodeKind::File => Ok(VfsMetadata {
                    file_type: VfsFileType::File,
                    len: node.length() as u64,
                    mtime: metdata.mtime,
                }),
                U8NodeKind::Directory => Ok(VfsMetadata {
                    file_type: VfsFileType::Directory,
                    len: 0,
                    mtime: metdata.mtime,
                }),
                U8NodeKind::Invalid => Err(VfsError::from("U8: Invalid node kind")),
            },
            None => Err(VfsError::NotFound),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Read, sync::Arc};

    use super::*;
    use crate::vfs::StaticFile;

    /// "実験トレーニング_データフォーマット.csv" in Shift-JIS
    const SJIS_NAME: &[u8] = &[
        0x8E, 0xC0, 0x8C, 0xB1, 0x83, 0x67, 0x83, 0x8C, 0x81, 0x5B, 0x83, 0x6A, 0x83, 0x93, 0x83,
        0x4F, 0x5F, 0x83, 0x66, 0x81, 0x5B, 0x83, 0x5E, 0x83, 0x74, 0x83, 0x48, 0x81, 0x5B, 0x83,
        0x7D, 0x83, 0x62, 0x83, 0x67, 0x2E, 0x63, 0x73, 0x76,
    ];
    const UNICODE_NAME: &str = "実験トレーニング_データフォーマット.csv";

    /// Builds a U8 archive containing `dir/<name>` for each entry in `files`.
    fn build_u8(dir: &[u8], files: &[(&[u8], &[u8])]) -> Vec<u8> {
        let node_count = 2 + files.len();
        let mut string_table = vec![0u8];
        let mut name_offsets = Vec::new();
        for name in std::iter::once(dir).chain(files.iter().map(|(n, _)| *n)) {
            name_offsets.push(string_table.len() as u32);
            string_table.extend_from_slice(name);
            string_table.push(0);
        }
        let node_table_size = node_count * 12 + string_table.len();
        let data_offset = (0x20 + node_table_size).next_multiple_of(0x20);

        let mut out = Vec::new();
        out.extend_from_slice(&U8_MAGIC_BYTES);
        out.extend_from_slice(&0x20u32.to_be_bytes());
        out.extend_from_slice(&(node_table_size as u32).to_be_bytes());
        out.extend_from_slice(&(data_offset as u32).to_be_bytes());
        out.extend_from_slice(&[0u8; 16]);
        let node = |kind: u8, name_offset: u32, offset: u32, length: u32| {
            let mut n = Vec::new();
            n.push(kind);
            n.extend_from_slice(&name_offset.to_be_bytes()[1..]);
            n.extend_from_slice(&offset.to_be_bytes());
            n.extend_from_slice(&length.to_be_bytes());
            n
        };
        // Root and `dir`
        out.extend(node(1, 0, 0, node_count as u32));
        out.extend(node(1, name_offsets[0], 0, node_count as u32));
        let mut data = Vec::new();
        for (i, (_, contents)) in files.iter().enumerate() {
            let offset = data_offset + data.len();
            out.extend(node(0, name_offsets[i + 1], offset as u32, contents.len() as u32));
            data.extend_from_slice(contents);
            data.resize(data.len().next_multiple_of(0x20), 0);
        }
        out.extend_from_slice(&string_table);
        out.resize(data_offset, 0);
        out.extend_from_slice(&data);
        out
    }

    const U8_MAGIC_BYTES: [u8; 4] = crate::util::u8_arc::U8_MAGIC;

    fn u8_fs(files: &[(&[u8], &[u8])]) -> U8Fs {
        let data: Arc<[u8]> = Arc::from(build_u8(b"dir", files));
        U8Fs::new(Box::new(StaticFile::new(data, None))).unwrap()
    }

    #[test]
    fn shift_jis_names_are_decoded() {
        let data = build_u8(b"dir", &[(SJIS_NAME, b"abc"), (b"readme.txt", b"def")]);
        let view = U8View::new(&data).unwrap();
        let names: Vec<_> = view.iter().map(|(_, _, name)| name.unwrap().into_owned()).collect();
        assert_eq!(names, ["dir", UNICODE_NAME, "readme.txt"]);
    }

    #[test]
    fn shift_jis_names_can_be_found() {
        let data = build_u8(b"dir", &[(SJIS_NAME, b"abc"), (b"readme.txt", b"def")]);
        let view = U8View::new(&data).unwrap();
        let path = Utf8UnixPath::new("dir").join(UNICODE_NAME);
        let (idx, node) = view.find(&path).expect("Unicode path should be found");
        assert_eq!(idx, 2);
        assert_eq!(view.get_name(node).unwrap(), UNICODE_NAME);
        assert!(view.find(Utf8UnixPath::new("dir/readme.txt")).is_some());
        assert!(view.find(Utf8UnixPath::new("dir/missing.txt")).is_none());
    }

    #[test]
    fn shift_jis_names_in_vfs() {
        let mut fs = u8_fs(&[(SJIS_NAME, b"abc"), (b"readme.txt", b"def")]);
        let entries = fs.read_dir(Utf8UnixPath::new("dir")).unwrap();
        assert_eq!(entries, [UNICODE_NAME, "readme.txt"]);

        // The paths `dtk u8 extract` builds from `read_dir` must be openable
        let path = Utf8UnixPath::new("dir").join(&entries[0]);
        assert!(fs.exists(&path).unwrap());
        let mut contents = String::new();
        fs.open(&path).unwrap().read_to_string(&mut contents).unwrap();
        assert_eq!(contents, "abc");
    }

    #[test]
    fn invalid_shift_jis_is_replaced() {
        // 0x81 is a lead byte with no valid trail byte
        let data = build_u8(b"dir", &[(b"a\x81.txt", b"abc")]);
        let view = U8View::new(&data).unwrap();
        let (_, node, name) = view.iter().nth(1).unwrap();
        assert!(node.is_file());
        assert_eq!(name.unwrap(), "a\u{FFFD}.txt");
    }
}
