ENCODINGS = ('utf-8', 'gbk', 'big5', 'shift_jis', 'cp866')


def detect(infos):
    raw = b''.join(item.orig_filename.encode('cp437') for item in infos if not item.flag_bits & 0x800)
    for encoding in ENCODINGS:
        try:
            raw.decode(encoding)
            return encoding
        except UnicodeDecodeError:
            pass
    return 'gbk'


def decode(name, utf8, encoding):
    return name if utf8 else name.encode('cp437').decode(encoding, errors='replace')
