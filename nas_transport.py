"""Bounded subprocess. Credentials are received on stdin, never in arguments or errors."""
import base64
import ftplib
import hashlib
import http.client
import io
import json
import os
import posixpath
import secrets
import shutil
import socket
import ssl
import sys
from contextlib import closing, suppress
from urllib.parse import quote


class TransferError(Exception):
    pass


class FTP:
    def __init__(self, cfg):
        self.conn = ftplib.FTP_TLS(context=ssl.create_default_context()) if cfg["tls"] else ftplib.FTP()
        self.conn.connect(cfg["host"],cfg["port"],timeout=15)
        self.conn.login(cfg["user"],cfg["password"])
        if cfg["tls"]:
            self.conn.prot_p()

    def put(self, name, file):
        self.conn.storbinary("STOR "+name,file,65536)

    def read(self, name, consume):
        self.conn.retrbinary("RETR "+name,consume,65536)

    def move(self, src, dst):
        self.conn.rename(src,dst)

    def delete(self, name):
        self.conn.delete(name)

    def close(self):
        self.conn.close()


class SFTP:
    def __init__(self,cfg):
        import paramiko
        self.transport = paramiko.Transport(socket.create_connection((cfg["host"],cfg["port"]),timeout=15))
        self.transport.start_client(timeout=15)
        digest = hashlib.sha256(self.transport.get_remote_server_key().asbytes()).digest()
        actual = "SHA256:"+base64.b64encode(digest).decode().rstrip("=")
        if not cfg["pin"]:
            raise TransferError("请向管理员核实后填写 SSH 主机指纹 "+actual)
        if not secrets.compare_digest(actual,cfg["pin"]):
            raise TransferError("SSH 主机指纹不匹配，未登录")
        self.transport.auth_password(cfg["user"],cfg["password"])
        self.conn = paramiko.SFTPClient.from_transport(self.transport)

    def put(self, name, file):
        self.conn.putfo(file,name)

    def read(self, name, consume):
        with self.conn.open(name,"rb") as f:
            while data := f.read(65536):
                consume(data)

    def move(self, src, dst):
        self.conn.rename(src,dst)

    def delete(self, name):
        self.conn.remove(name)

    def close(self):
        self.transport.close()


class SMB:
    def __init__(self,cfg):
        import smbclient
        self.conn = smbclient
        self.root = "\\\\"+cfg["host"]+"\\"+cfg["share"]
        self.options = dict(port=cfg["port"], username=cfg["user"], password=cfg["password"],
                            connection_timeout=15, require_signing=True)
        smbclient.register_session(cfg["host"],**self.options)

    def path(self, name):
        return self.root+name.replace("/","\\")

    def put(self, name, file):
        with self.conn.open_file(self.path(name),"xb",**self.options) as out:
            shutil.copyfileobj(file,out)

    def read(self, name, consume):
        with self.conn.open_file(self.path(name),"rb",**self.options) as f:
            while data := f.read(65536):
                consume(data)

    def move(self, src, dst):
        self.conn.rename(self.path(src),self.path(dst),**self.options)

    def delete(self, name):
        self.conn.remove(self.path(name),**self.options)

    def close(self):
        self.conn.reset_connection_cache()


class DAV:
    def __init__(self,cfg):
        self.cfg = cfg
        auth = (cfg["user"]+":"+cfg["password"]).encode()
        self.auth = "Basic "+base64.b64encode(auth).decode()

    def request(self, method, path, body=None, consume=None, extra=None):
        c = self.cfg
        connection = http.client.HTTPSConnection if c["tls"] else http.client.HTTPConnection
        headers = {"Authorization":self.auth, **(extra or {})}
        if body:
            headers["Content-Length"] = str(body.seek(0,2))
            body.seek(0)
        with closing(connection(c["host"],c["port"],timeout=25)) as client:
            client.request(method,quote(path),body,headers)
            resp = client.getresponse()
            if resp.status not in (200,201,204):
                raise TransferError("WebDAV "+method+" 返回 "+str(resp.status))
            if consume:
                while data := resp.read(65536):
                    consume(data)

    def put(self,name,file):
        self.request("PUT",name,file)

    def read(self,name,consume):
        self.request("GET",name,consume=consume)

    def move(self,src,dst):
        c = self.cfg
        url = ("https" if c["tls"] else "http")+f'://{c["host"]}:{c["port"]}'+quote(dst)
        self.request("MOVE",src,extra={"Destination":url,"Overwrite":"F"})

    def delete(self,name):
        self.request("DELETE",name)

    def close(self):
        pass


def deliver(cfg, file, name, probe=False):
    from nas_nfs import NFS
    cls = dict(ftp=FTP,sftp=SFTP,smb=SMB,nfs=NFS,webdav=DAV)[cfg["protocol"]]
    final = posixpath.join(cfg["folder"],name)
    tmp = final+"."+secrets.token_hex(8)+".part"
    expected = hashlib.sha256()
    while data := file.read(65536):
        expected.update(data)
    file.seek(0)
    with closing(cls(cfg)) as client:
        try:
            client.put(tmp,file)
            actual = hashlib.sha256()
            client.read(tmp,actual.update)
            if actual.digest() != expected.digest():
                raise TransferError("回读校验失败")
            client.move(tmp,final)
        except Exception:
            with suppress(Exception):
                client.delete(tmp)
            raise
        if probe:
            client.delete(final)


def main(payload):
    cfg = payload["config"]
    if not payload.get("path"):
        deliver(cfg,io.BytesIO(os.urandom(256)),"ipam-probe-"+secrets.token_hex(10),True)
        return
    import pyzipper
    import tempfile
    with tempfile.TemporaryFile() as f:
        with pyzipper.AESZipFile(f,"w",compression=pyzipper.ZIP_DEFLATED,encryption=pyzipper.WZ_AES) as archive:
            archive.setpassword(payload["key"].encode())
            archive.setencryption(pyzipper.WZ_AES,nbits=256)
            archive.write(payload["path"],os.path.basename(payload["path"]))
        f.seek(0)
        deliver(cfg,f,payload["name"])


if __name__ == "__main__":
    try:
        main(json.load(sys.stdin))
    except TransferError as exc:
        print(str(exc))
        sys.exit(1)
    except Exception as exc:
        print("传输失败（"+type(exc).__name__+"），请检查服务、账号及目录权限")
        sys.exit(1)
