"""User-space NFS client. Pinned to libnfs ABI 14, run only in transfer worker."""
import ctypes as c
import os
from contextlib import contextmanager


class NFS:
    def __init__(self, options):
        self.lib = c.CDLL("libnfs.so.14")
        self.lib.nfs_init_context.restype = c.c_void_p
        self.ctx = c.c_void_p(self.lib.nfs_init_context())
        if not self.ctx:
            raise OSError()
        try:
            for field in ("uid","gid","version","timeout"):
                fn = getattr(self.lib, "nfs_set_" + field)
                fn.restype = c.c_int if field == "version" else None
                if fn(self.ctx, int(options.get(field,15000))) not in (0,None):
                    raise OSError()
            self.call("mount", options["host"].encode(), options["share"].encode())
        except Exception:
            self.close()
            raise

    def call(self, op, *args):
        n = getattr(self.lib,"nfs_"+op)(self.ctx,*args)
        if n < 0:
            raise OSError(-n, op)
        return n

    @contextmanager
    def handle(self, name, write):
        fh = c.c_void_p()
        if write:
            self.call("open2",name.encode(),os.O_WRONLY | os.O_CREAT | os.O_EXCL,0o600,c.byref(fh))
        else:
            self.call("open",name.encode(),os.O_RDONLY,c.byref(fh))
        try:
            yield fh
        finally:
            self.call("close",fh)

    def put(self, name, file):
        with self.handle(name,True) as fh:
            while data := file.read(65536):
                while data:
                    n = self.call("write",fh,c.c_uint64(len(data)),data)
                    if not n:
                        raise OSError()
                    data = data[n:]
            self.call("fsync",fh)

    def read(self, name, consume):
        with self.handle(name,False) as fh:
            buf = c.create_string_buffer(65536)
            while n := self.call("read",fh,c.c_uint64(len(buf)),buf):
                consume(buf.raw[:n])

    def move(self, src, dst):
        self.call("rename",src.encode(),dst.encode())

    def delete(self, name):
        self.call("unlink",name.encode())

    def close(self):
        self.lib.nfs_destroy_context.restype = None
        self.lib.nfs_destroy_context(self.ctx)
