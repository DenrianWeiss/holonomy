"""Read the same logical extents and sparse holes as the guest pager."""
import struct

def chunks(base,index,off,size,n):
    if not n:
        if off+size>len(index):
            raise ValueError('inline range')
        yield index[off:off+size]
        return
    pos=0
    for i in range(n-1):
        logical,start,blocks=struct.unpack_from('<III',index,off+i*12)
        at=logical*4096
        if not blocks or at<pos or at>=size or at+blocks*4096>(size+4095)&~4095:
            raise ValueError('invalid extent')
        while pos<at:
            zeros=min(at-pos,1<<20)
            yield bytes(zeros)
            pos+=zeros
        disk=min(start>>20,3)
        with (base/f'pages{disk}.img').open('rb') as f:
            f.seek((start-(disk<<20))*4096)
            end=min(size,at+blocks*4096)
            while pos<end:
                data=f.read(min(end-pos,1<<20))
                if not data:
                    raise ValueError('short disk read')
                yield data
                pos+=len(data)
    while pos<size:
        zeros=min(size-pos,1<<20)
        yield bytes(zeros)
        pos+=zeros
