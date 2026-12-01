#[derive(Debug, Clone, PartialEq)]
pub struct Header {
    pub id: u16,
    pub flags: Flags,
    pub qdcount: u16,
    pub ancount: u16,
    pub nscount: u16,
    pub arcount: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Flags {
    pub qr: bool,
    pub opcode: u8,
    pub rd: bool,
    pub rcode: u8,
}
impl Flags{
    pub fn from_u16(flags: u16) -> Self {
        let qr = (flags & 0x8000) != 0;
        let opcode = ((flags >> 11) & 0xF) as u8;
        let rd = (flags & 0x0100) != 0;
        let rcode = (flags & 0x000F) as u8;
        Self { qr, opcode, rd, rcode }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Question {
    pub name: String,
    pub qtype: u16,
    pub qclass: u16,
}

fn read_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes = buf.get(offset..offset + 2)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

pub fn parse_question(buf: &[u8], offset: usize) -> Option<(Question, usize)> {
    let mut pos = offset;
    let mut labels: Vec<String> = Vec::new();

    loop {
        let len = *buf.get(pos)? as usize;
        pos += 1;

        if len == 0 {
            break;
        }

        let bytes = buf.get(pos..pos + len)?;
        labels.push(String::from_utf8_lossy(bytes).into_owned());
        pos += len;
    }

    let name = labels.join(".");

    let qtype = read_u16(buf, pos)?;
    let qclass = read_u16(buf, pos+2)?;
    pos += 4;

    Some((Question { name, qtype, qclass }, pos))

}

pub fn parse_header(buf: &[u8]) -> Option<Header>{

    let id      = read_u16(buf, 0)?;
    let flags   = read_u16(buf, 2)?;
    let qdcount = read_u16(buf, 4)?;
    let ancount = read_u16(buf, 6)?;
    let nscount = read_u16(buf, 8)?;
    let arcount = read_u16(buf, 10)?;

    let flags = Flags::from_u16(flags);

    Some(Header {
        id,
        flags,
        qdcount,
        ancount,
        nscount,
        arcount,
    })
}

#[derive(Debug, Clone, PartialEq)]
pub struct Query{
    pub header: Header,
    pub question: Question,
    pub question_end: usize,
}

pub fn parse_query(buf: &[u8]) -> Option<Query>{
    let header = parse_header(buf)?;
    if header.qdcount != 1 || header.flags.qr || header.flags.opcode != 0{
        return None;
    }

    let (question, question_end) = parse_question(buf, 12)?;

    Some(Query{
        header,
        question,
        question_end,
    })

}

const QR: u16 = 0x8000;
const RA: u16 = 0x0080;
const TC: u16 = 0x0200;
const RCODE_MASK: u16 = 0x000F;
const RCODE_NXDOMAIN: u16 = 0x0003;

pub fn build_nxdomain(packet: &[u8], question_end: usize) -> Option<Vec<u8>>{
    if question_end < 12 || question_end > packet.len(){
        return None;
    }

    let mut reply: Vec<u8> = packet[..question_end].to_vec();

    let mut flags = read_u16(&reply, 2)?;

    flags |= QR;
    flags |= RA;
    flags &= !TC;
    flags &= !RCODE_MASK;
    flags |= RCODE_NXDOMAIN;

    reply[6..12].fill(0); // clear counts (ancount, nscount, arcount)

    let bytes = flags.to_be_bytes();
    reply[2..4].copy_from_slice(&bytes);

    Some(reply)

}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_query_header() {
        let buf = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let h = parse_header(&buf).unwrap();
        assert_eq!(h.id, 0x1234);
        assert!(!h.flags.qr);
        assert!(h.flags.rd);
        assert_eq!(h.qdcount, 1);
    }

    #[test]
    fn rejects_short_buffer() {
        assert!(parse_header(&[0u8; 11]).is_none());
    }

    #[test]
    fn parses_question(){
        let buf = [
            0x03, b'w', b'w', b'w',
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm',
            0x00,
            0x00, 0x01,
            0x00, 0x01
        ];
        let (q, pos) = parse_question(&buf, 0).unwrap();
        assert_eq!(q.name, "www.example.com");
        assert_eq!(q.qtype, 1);
        assert_eq!(q.qclass, 1);
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn rejects_truncated_name() {
        // length byte claims 7 bytes but only 3 follow
        let buf = [0x07, b'a', b'b', b'c'];
        assert!(parse_question(&buf, 0).is_none());
    }

    #[test]
    fn rejects_missing_qtype_qclass() {
        // valid name, but the packet ends before QTYPE/QCLASS
        let buf = [0x03, b'c', b'o', b'm', 0x00, 0x00];
        assert!(parse_question(&buf, 0).is_none());
    }

    #[test]
    fn rejects_compression_pointer() {
        let buf = [0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01];
        assert!(parse_question(&buf, 0).is_none());
    }

    #[test]
    fn parses_at_nonzero_offset() {
        // 12 junk bytes standing in for a header, then the question
        let mut buf = vec![0u8; 12];
        buf.extend_from_slice(&[0x03, b'c', b'o', b'm', 0x00, 0x00, 0x01, 0x00, 0x01]);
        let (q, pos) = parse_question(&buf, 12).unwrap();
        assert_eq!(q.name, "com");
        assert_eq!(pos, buf.len());
    }

    #[test]
    fn parses_full_query() {
        let buf = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // header
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, 0x00, 0x01, // QTYPE A, QCLASS IN
        ];
        let q = parse_query(&buf).unwrap();
        assert_eq!(q.header.id, 0x1234);
        assert_eq!(q.question.name, "example.com");
        assert_eq!(q.question_end, buf.len());
    }

    #[test]
    fn parses_query_with_edns0_record() {
        let buf = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, // header
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, 0x00, 0x01, // QTYPE A, QCLASS IN
            0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // OPT record
        ];
        let q = parse_query(&buf).unwrap();
        assert!(q.question_end < buf.len());
        assert_eq!(q.question_end, buf.len() - 11);
    }

    #[test]
    fn builds_nxdomain_response() {
        let buf = [
            0x12, 0x34, 0x03, 0x00, 0x00, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x04,
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, 0x00, 0x01,
        ];
        let query = parse_query(&buf).unwrap();
        let reply = build_nxdomain(&buf, query.question_end).unwrap();
        let header = parse_header(&reply).unwrap();

        assert_eq!(header.id, query.header.id);
        assert!(header.flags.qr);
        assert_eq!(header.flags.rcode, 3);
        assert!(header.flags.rd);
        assert_eq!(header.qdcount, 1);
        assert_eq!(header.ancount, 0);
        assert_eq!(header.nscount, 0);
        assert_eq!(header.arcount, 0);
        assert_ne!(reply[3] & 0x80, 0); // RA
        assert_eq!(reply[2] & 0x02, 0); // TC
        assert_eq!(reply.len(), query.question_end);
        let (question, end) = parse_question(&reply, 12).unwrap();
        assert_eq!(question, query.question);
        assert_eq!(end, query.question_end);
    }

    #[test]
    fn nxdomain_discards_edns0_record() {
        let buf = [
            0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
            0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e',
            0x03, b'c', b'o', b'm', 0x00,
            0x00, 0x01, 0x00, 0x01,
            0x00, 0x00, 0x29, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        let query = parse_query(&buf).unwrap();
        let reply = build_nxdomain(&buf, query.question_end).unwrap();

        assert_eq!(query.question_end, buf.len() - 11);
        assert_eq!(reply.len(), query.question_end);
        assert_eq!(&reply[12..], &buf[12..query.question_end]);
        assert_eq!(parse_header(&reply).unwrap().arcount, 0);
        let (question, end) = parse_question(&reply, 12).unwrap();
        assert_eq!(question, query.question);
        assert_eq!(end, query.question_end);
    }

    #[test]
    fn nxdomain_rejects_invalid_question_end() {
        let buf = [0u8; 12];
        assert!(build_nxdomain(&buf, 11).is_none());
        assert!(build_nxdomain(&buf, 13).is_none());
    }

    #[test]
    fn rejects_response_packet() {
        let mut buf = [0u8; 12];
        buf[2] = 0x81; // QR set
        buf[5] = 0x01; // qdcount = 1
        assert!(parse_query(&buf).is_none());
    }
}