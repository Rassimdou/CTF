import struct

def box(t, payload):
    return struct.pack('>I', len(payload)+8) + t + payload

def full(t, ver, flags, payload):
    return box(t, struct.pack('>B3s', ver, flags.to_bytes(3,'big')) + payload)

def mvhd(timescale=1000, duration=1000):
    p = struct.pack('>IIII', 0,0,timescale,duration)
    p += struct.pack('>ihh', 0x00010000, 0x0100, 0)  # rate, volume, reserved
    p += b'\x00'*8
    m = [0x00010000,0,0, 0,0x00010000,0, 0,0,0x40000000]
    p += b''.join(struct.pack('>i',x) for x in m)
    p += b'\x00'*24
    p += struct.pack('>I', 2)  # next track id
    return full(b'mvhd',0,0,p)

def tkhd(w,h,duration=1000):
    p = struct.pack('>IIIII', 0,0,1,0,duration)
    p += b'\x00'*8
    p += struct.pack('>hhhh', 0,0,0,0)
    m = [0x00010000,0,0, 0,0x00010000,0, 0,0,0x40000000]
    p += b''.join(struct.pack('>i',x) for x in m)
    p += struct.pack('>II', w<<16, h<<16)
    return full(b'tkhd',0,7,p)

def mdhd(timescale=1000, duration=1000):
    p = struct.pack('>IIII', 0,0,timescale,duration)
    p += struct.pack('>HH', 0x55c4, 0)
    return full(b'mdhd',0,0,p)

def hdlr():
    p = b'\x00'*4 + b'vide' + b'\x00'*12 + b'VideoHandler\x00'
    return full(b'hdlr',0,0,p)

def vmhd():
    return full(b'vmhd',0,1, struct.pack('>HHHH',0,0,0,0))

def dref_selfcontained():
    ent = full(b'url ',0,1,b'')
    return full(b'dref',0,0, struct.pack('>I',1)+ent)

def dref_alis(path, nlvl_from=0, nlvl_to=0, volume=b'', filename=b''):
    p = b'\x00'*10
    p += bytes([min(len(volume),27)]) + volume.ljust(27,b'\x00')[:27]
    p += b'\x00'*12
    p += bytes([min(len(filename),63)]) + filename.ljust(63,b'\x00')[:63]
    p += b'\x00'*16
    p += struct.pack('>HH', nlvl_from, nlvl_to)
    p += b'\x00'*16
    # TLV: type 2 = absolute path
    pb = path if isinstance(path,bytes) else path.encode()
    if len(pb)%2: pb += b'\x00'
    p += struct.pack('>HH', 2, len(pb)) + pb
    p += struct.pack('>hH', -1, 0)   # terminator
    ent = full(b'alis',0,0,p)
    return full(b'dref',0,0, struct.pack('>I',1)+ent)

def stsd_video(fourcc, w, h, dri=1, extradata=b''):
    e = b'\x00'*6 + struct.pack('>H', dri)
    e += struct.pack('>HH', 0,0) + b'\x00'*12
    e += struct.pack('>HH', w, h)
    e += struct.pack('>II', 0x00480000, 0x00480000)
    e += struct.pack('>I', 0)
    e += struct.pack('>H', 1)
    e += b'\x00'*32
    e += struct.pack('>H', 24)
    e += struct.pack('>h', -1)
    e += extradata
    return full(b'stsd',0,0, struct.pack('>I',1) + box(fourcc, e))

def stbl(fourcc, w, h, samples, extradata=b''):
    # samples: list of (offset,size)
    n = len(samples)
    s = stsd_video(fourcc, w, h, extradata=extradata)
    s += full(b'stts',0,0, struct.pack('>I',1) + struct.pack('>II', n, 100))
    s += full(b'stsc',0,0, struct.pack('>I',1) + struct.pack('>III', 1,1,1))
    s += full(b'stsz',0,0, struct.pack('>II',0,n) + b''.join(struct.pack('>I',sz) for _,sz in samples))
    s += full(b'stco',0,0, struct.pack('>I',n) + b''.join(struct.pack('>I',off) for off,_ in samples))
    s += full(b'stss',0,0, struct.pack('>I',n) + b''.join(struct.pack('>I',i+1) for i in range(n)))
    return box(b'stbl', s)

def build(fourcc, w, h, samples, drefbox, mdat=b'', extradata=b''):
    minf = box(b'minf', vmhd() + box(b'dinf', drefbox) + stbl(fourcc,w,h,samples,extradata))
    mdia = box(b'mdia', mdhd() + hdlr() + minf)
    trak = box(b'trak', tkhd(w,h) + mdia)
    moov = box(b'moov', mvhd() + trak)
    ftyp = box(b'ftyp', b'qt  ' + struct.pack('>I',512) + b'qt  ')
    head = ftyp + moov
    return head, mdat

def selfcontained(fourcc, w, h, data, extradata=b''):
    # build with placeholder, then fix offset
    dr = dref_selfcontained()
    head,_ = build(fourcc,w,h,[(0,len(data))],dr,extradata=extradata)
    off = len(head)+8
    head,_ = build(fourcc,w,h,[(off,len(data))],dr,extradata=extradata)
    assert len(head)+8 == off
    return head + box(b'mdat', data)
