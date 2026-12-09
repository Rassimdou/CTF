import struct, sys, json, urllib.request, io, os
sys.path.insert(0,'/home/rassim/ctf/huddle')
import mp4build as M

def stsd_pal(fourcc, w, h, depth, palette):
    e  = b'\x00'*6 + struct.pack('>H',1)
    e += struct.pack('>HH',0,0) + b'\x00'*12
    e += struct.pack('>HH', w, h)
    e += struct.pack('>II',0x00480000,0x00480000)
    e += struct.pack('>I',0) + struct.pack('>H',1) + b'\x00'*32
    e += struct.pack('>H', depth)
    e += struct.pack('>h', 0)          # color_table_id = 0 -> table follows
    # color table
    ct  = struct.pack('>I', 0)         # color table seed
    ct += struct.pack('>H', 0)         # flags
    ct += struct.pack('>H', len(palette)-1)   # size = n-1
    for (r,g,b) in palette:
        ct += struct.pack('>HHHH', 0, r*257, g*257, b*257)
    e += ct
    return M.full(b'stsd',0,0, struct.pack('>I',1)+M.box(fourcc,e))

def build_reader(path, w, h, off, palette, depth=8):
    orig = M.stsd_video
    M.stsd_video = lambda fourcc,W,H,dri=1,extradata=b'': stsd_pal(fourcc,W,H,depth,palette)
    head,_ = M.build(b'raw ', w, h, [(off, w*h)], M.dref_alis(path,0,0))
    M.stsd_video = orig
    return head

def bitplane_palette(bit):
    return [((255,255,255) if (i>>bit)&1 else (0,0,0)) for i in range(256)]
