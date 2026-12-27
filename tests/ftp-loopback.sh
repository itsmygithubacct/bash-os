# Run with both tests/ftp-loopback.sh in the isolated reference container.
start_ftp_server() {
ulimit -v 4000000 -t 60
/usr/bin/python3 -u - <<'PY' &
import socket
import signal
from http.server import HTTPServer, BaseHTTPRequestHandler
from threading import Thread

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == '/missing':
            self.send_error(404)
            return
        self.send_response(200)
        self.send_header("Content-Length", "6")
        self.end_headers()
        self.wfile.write(b"hello\n")

signal.alarm(25)
http = HTTPServer(('127.0.0.1', 21211), Handler)
Thread(target=http.serve_forever, daemon=True).start()
with socket.create_server(('127.0.0.1',21210)) as server:
    while True:
        c,_ = server.accept()
        with c, c.makefile('rb') as stream:
            def reply(msg):
                c.sendall((msg+'\r\n').encode())
            reply('220-Welcome\r\n220 Ready')
            data = target = None
            legacy = False
            for line in stream:
                op,_,arg = line.decode().rstrip().partition(' ')
                if op not in ('PASS','EPRT','PORT'):
                    print('command',op,arg)
                if op == 'USER':
                    legacy = arg == 'legacy'
                if op == 'QUIT':
                    reply('221 Bye')
                    break
                elif op == 'USER': reply('331 Password required')
                elif op == 'PASS': reply('230 Logged in')
                elif op == 'SYST': reply('215 UNIX Type: L8')
                elif op == 'FEAT': reply('211-Features\r\n SIZE\r\n MDTM\r\n211 End')
                elif op == 'PWD': reply('257 "/"')
                elif op == 'SIZE': reply('213 6')
                elif op == 'MDTM': reply('213 20250102030405')
                elif op == 'RNFR': reply('350 Ready')
                elif op == 'DELE': reply('550 File absent')
                elif op == 'EPSV' and legacy: reply('500 Unsupported')
                elif op in ('EPSV','PASV'):
                    data = socket.create_server(('127.0.0.1',0))
                    port = data.getsockname()[1]
                    reply(f'229 OK (|||{port}|)' if op=='EPSV' else
                          f'227 OK (127,0,0,1,{port//256},{port%256})')
                elif op in ('EPRT','PORT'):
                    target = int(arg.split('|')[3]) if op=='EPRT' else sum(a*b for a,b in zip(map(int,arg.split(',')[4:]),(256,1)))
                    reply('200 Active')
                elif op in ('RETR','LIST','NLST','STOR','APPE'):
                    reply('150 Sending')
                    if data:
                        sock,_ = data.accept()
                        data.close()
                        data = None
                    else:
                        sock = socket.create_connection(('127.0.0.1',target))
                    with sock:
                        if op in ('STOR','APPE'):
                            print('upload',sock.makefile('rb').read())
                        else:
                            sock.sendall(b'hello\n' if op=='RETR' else b'file\r\n')
                    reply('226 Done')
                else: reply('200 OK')
PY
server=$!
trap 'kill "$server" 2>/dev/null || :' EXIT
/usr/bin/sleep 0.3
}
if [[ ${BASH_SOURCE[0]} != "$0" ]]; then return; fi
start_ftp_server
for opts in -n -nA; do
ftp "$opts" 127.0.0.1 21210 <<'END'
user test sample
pwd
cd dir
cdup
binary
size file
modtime file
system
quote NOOP
rename one two
delete missing
mkdir dir
rmdir dir
ls
dir
get file -
put /etc/debian_version test
ascii
type
status
close
bye
END
echo "$?"
done
ftp -nv -P 21210 127.0.0.1 <<'END'
user test sample
pwd
system
features
quote NOOP
delete missing
bye
END
echo "$?"
ftp -n <<'END'
open 127.0.0.1 21210
user legacy sample
nlist
get file -
bye
END
echo "$?"
ftp -o - ftp://test:sample@127.0.0.1:21210/dir/file
echo "$?"
ftp -u ftp://test:sample@127.0.0.1:21210/dir/file /etc/debian_version
echo "$?"
for path in file missing; do
    ftp -o - "http://127.0.0.1:21211/$path" 2>&1
    echo "$?"
done
trap - EXIT
kill "$server"
wait "$server" 2>/dev/null || :
