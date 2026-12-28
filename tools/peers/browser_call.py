"""Real browsers as the far end of a DTLS-SRTP call to Wave.

A browser makes a WebRTC offer for its fake microphone. This script turns the
offer into a SIP INVITE, and the answer back into a description the browser
takes. In between it is the agent a browser needs on a path without NAT: it
answers ICE checks (ice-lite) and passes every other datagram on unread.

  browser <--ICE, DTLS, SRTP, SRTCP--> this script <--the same less ICE--> Wave
                                       this script <-------- SIP --------> Wave

What is judged is the browser's own report: whether its handshake finished and
under which SRTP profile, whether packets it could open came back, whether there
was sound in them (Wave's graph echoes, so sound went both ways), and whether a
sender report arrived. Unlike sip_ua.py's peer, this one IS an oracle for DTLS,
SRTP and SRTCP: nothing in it is shared with what it checks.

  browser_call.py chromium|firefox --work DIR --call SETUP:PROFILE ...
  browser_call.py chromium|firefox --work DIR --impostor SETUP

SETUP is the `a=setup` the INVITE carries. `actpass` has Wave start the
handshake, `active` has it wait. PROFILE is what the browser must report,
if it reports one: Firefox does not, and then only a `tls` that agrees to no
other says which it was.

With --impostor the INVITE names another certificate than the browser shows, as
if somebody else had answered on the media path. The call must bring nothing.
Standard library only.
"""
import argparse
import binascii
import hashlib
import hmac
import http.server
import json
import os
import queue
import select
import signal
import socket
import struct
import subprocess
import sys
import threading
import time

import sip_ua

UFRAG, PWD = "wave", "wavewavewavewavewavewave"
SIP = ("127.0.0.1", 5072)
OWN_SIP = ("127.0.0.1", 5071)
OWN_MEDIA = ("127.0.0.1", 5010)

PAGE = """<!doctype html><meta charset=utf-8><body><script>
const post=(p,b)=>fetch(p,{method:'POST',body:b});
(async()=>{
 try{
  const mic=await navigator.mediaDevices.getUserMedia({audio:true});
  for(;;){
   const next=await fetch('/next'); if(next.status!==200) break;
   const pc=new RTCPeerConnection({iceServers:[]});
   for(const t of mic.getTracks()) pc.addTrack(t,mic);
   // A track nobody plays is not decoded, and its energy stays 0.
   pc.ontrack=e=>{ const a=new Audio(); a.srcObject=new MediaStream([e.track]); a.play(); };
   await pc.setLocalDescription(await pc.createOffer());
   const sdp=await (await post('/offer',pc.localDescription.sdp)).text();
   await pc.setRemoteDescription({type:'answer',sdp});
   for(let on=true;on;){
    await new Promise(r=>setTimeout(r,250));
    const r={connection:pc.connectionState};
    for(const s of (await pc.getStats()).values()){
     if(s.type==='transport') r.srtp=s.srtpCipher;
     if(s.type==='inbound-rtp'){ r.packets=s.packetsReceived; r.energy=s.totalAudioEnergy; }
     if(s.type==='remote-outbound-rtp') r.reports=s.packetsSent;
    }
    on=(await (await post('/stats',JSON.stringify(r))).text())==='go on';
   }
   pc.close();
  }
 }catch(e){ post('/error',String(e)); }
})();
</script>"""


class Web(http.server.BaseHTTPRequestHandler):
    """The page's side: what it says goes to the main thread, which answers."""

    def log_message(self, *a):
        pass

    def reply(self, body, kind="text/plain"):
        self.send_response(200 if body is not None else 204)
        self.send_header("content-type", kind)
        self.end_headers()
        self.wfile.write((body or "").encode())

    def ask(self, what, body=""):
        answer = queue.Queue()
        self.server.asked.put((what, body, answer))
        self.reply(answer.get())

    def do_GET(self):
        if self.path == "/":
            return self.reply(PAGE, "text/html")
        self.ask(self.path) if self.path == "/next" else self.reply(None)

    def do_POST(self):
        self.ask(self.path, self.rfile.read(int(self.headers.get("content-length", 0))).decode())


def browser_command(browser, work, url):
    if browser == "chromium":
        return ["chromium", "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
                "--disable-dev-shm-usage", "--disable-background-networking", "--disable-component-update",
                "--disable-sync", "--use-fake-device-for-media-stream", "--use-fake-ui-for-media-stream",
                "--autoplay-policy=no-user-gesture-required",
                "--disable-features=WebRtcHideLocalIpsWithMdns", "--user-data-dir=" + work + "/chromium", url]
    prof = work + "/firefox"
    os.makedirs(prof, exist_ok=True)
    prefs = {
        "media.peerconnection.ice.obfuscate_host_addresses": False,
        "media.navigator.streams.fake": True,
        "media.navigator.permission.disabled": True,
        "media.autoplay.default": 0,
        "browser.shell.checkDefaultBrowser": False,
        "browser.aboutwelcome.enabled": False,
        "datareporting.policy.dataSubmissionEnabled": False,
        "toolkit.telemetry.enabled": False,
        "app.normandy.enabled": False,
        "network.captive-portal-service.enabled": False,
        "network.connectivity-service.enabled": False,
        "browser.safebrowsing.downloads.remote.enabled": False,
        "security.sandbox.content.level": 0,
    }
    with open(prof + "/user.js", "w") as f:
        for k, v in prefs.items():
            f.write(f"user_pref({json.dumps(k)}, {json.dumps(v)});\n")
    return ["firefox", "--headless", "--no-remote", "--profile", prof, url]


def stun_reply(d, addr):
    """A binding success for check `d` (RFC 8489), signed with our password."""
    ip, port = socket.inet_aton(addr[0]), addr[1] ^ 0x2112
    attrs = struct.pack("!HHBBH", 0x0020, 8, 0, 1, port)
    attrs += bytes(a ^ b for a, b in zip(ip, b"\x21\x12\xa4\x42"))

    def head(n):
        return struct.pack("!HHI", 0x0101, n, 0x2112A442) + d[8:20]

    mac = hmac.new(PWD.encode(), head(len(attrs) + 24) + attrs, hashlib.sha1).digest()
    attrs += struct.pack("!HH", 0x0008, 20) + mac
    crc = (binascii.crc32(head(len(attrs) + 8) + attrs) & 0xFFFFFFFF) ^ 0x5354554E
    return head(len(attrs) + 8) + attrs + struct.pack("!HHI", 0x8028, 4, crc)


def line(sdp, start):
    return next(l for l in sdp.split("\r\n") if l.startswith(start))


def to_sip(offer, setup, impostor):
    """The browser's offer with its media at our port: what a gateway would send."""
    shown = line(offer, "a=fingerprint:")
    if impostor:
        shown = shown[:-2] + ("00" if shown[-2:] != "00" else "01")
    formats = line(offer, "m=audio ").split(" ", 3)[3]
    return "\r\n".join([
        "v=0", "o=- 1 1 IN IP4 " + OWN_MEDIA[0], "s=-", "c=IN IP4 " + OWN_MEDIA[0], "t=0 0",
        f"m=audio {OWN_MEDIA[1]} UDP/TLS/RTP/SAVPF {formats}",
        shown, "a=setup:" + setup, "a=rtcp-mux", ""])


def to_browser(offer, answer, at):
    """Wave's answer with our ICE: its fingerprint, role and profile as they are."""
    mid = line(offer, "a=mid:")
    _, _, profile, formats = line(answer, "m=audio ").split(" ", 3)
    return "\r\n".join([
        "v=0", "o=- 1 1 IN IP4 " + at[0], "s=-", "t=0 0", "a=ice-lite", "a=group:BUNDLE " + mid[6:],
        f"m=audio {at[1]} {profile} {formats}", "c=IN IP4 " + at[0], mid, "a=sendrecv",
        line(answer, "a=rtcp-mux"), "a=ice-ufrag:" + UFRAG, "a=ice-pwd:" + PWD,
        line(answer, "a=fingerprint:"), line(answer, "a=setup:"), line(answer, "a=rtpmap:"),
        f"a=candidate:1 1 udp 2130706431 {at[0]} {at[1]} typ host", "a=end-of-candidates", ""])


class Calls:
    def __init__(self, at):
        def udp(where):
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind(where)
            return s

        self.outer, self.inner, self.sip = udp((at, 0)), udp(OWN_MEDIA), udp(OWN_SIP)
        self.media_to = None
        self.browser = None
        self.from_wave = 0

    def carry(self, wait):
        """Pass datagrams on for at most `wait` seconds."""
        for s in select.select([self.outer, self.inner], [], [], wait)[0]:
            d, addr = s.recvfrom(4096)
            if s is self.inner:
                self.from_wave += 1
                if self.browser:
                    self.outer.sendto(d, self.browser)
            elif d[0] < 4:
                if d[:2] == b"\x00\x01":
                    self.browser = addr
                    self.outer.sendto(stun_reply(d, addr), addr)
            elif self.media_to:
                self.inner.sendto(d, self.media_to)

    def request(self, message, again=5):
        """Send a request until it has a final response."""
        for _ in range(again):
            self.sip.sendto(message, SIP)
            until = time.monotonic() + 0.5
            while time.monotonic() < until:
                self.carry(0.01)
                if select.select([self.sip], [], [], 0)[0]:
                    d = self.sip.recv(2048)
                    if d.startswith(b"SIP/2.0 ") and not d.startswith(b"SIP/2.0 1"):
                        return d.decode()
        return ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("browser", choices=["chromium", "firefox"])
    ap.add_argument("--work", required=True, help="an empty folder for the browser's profile and log")
    ap.add_argument("--at", required=True, help="an address of this machine that is not a loopback one")
    ap.add_argument("--secs", type=float, default=45, help="how long one call may take")
    ap.add_argument("--call", action="append", default=[], metavar="SETUP:PROFILE")
    ap.add_argument("--impostor", action="append", default=[], metavar="SETUP")
    a = ap.parse_args()
    a.call += [i + ":" for i in a.impostor]

    web = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Web)
    web.daemon_threads = True
    web.handle_error = lambda *_: None  # the browser is ended mid-request
    web.asked = queue.Queue()
    threading.Thread(target=web.serve_forever, daemon=True).start()
    env = dict(os.environ, HOME=a.work, MOZ_CRASHREPORTER_DISABLE="1", MOZ_DISABLE_CONTENT_SANDBOX="1")
    env.pop("TMPDIR", None)  # Chromium keeps a socket there, whose path has to be short
    log = open(a.work + "/browser.log", "w")
    br = subprocess.Popen(browser_command(a.browser, a.work, f"http://127.0.0.1:{web.server_port}/"),
                          env=env, stdout=log, stderr=subprocess.STDOUT, start_new_session=True)
    calls = Calls(a.at)

    def from_page(what, until):
        """The page's next word, passing datagrams on meanwhile."""
        while time.monotonic() < until and br.poll() is None:
            calls.carry(0.01)
            try:
                path, body, answer = web.asked.get_nowait()
            except queue.Empty:
                continue
            if path == what:
                return body, answer
            if path == "/error":
                print("browser:", body, flush=True)
                answer.put(None)
                return None, None
            answer.put(None)
        return None, None

    failed = 0
    try:
        for n, call in enumerate(a.call):
            setup, profile = call.split(":")
            ok, seen = one_call(calls, from_page, n, setup, profile, a.secs)
            failed += not ok
            print(f"{'ok' if ok else 'FAILED'} {a.browser} setup={setup} {seen}", flush=True)
            if not ok:
                break
    finally:
        for sig in (signal.SIGTERM, signal.SIGKILL):
            try:
                os.killpg(br.pid, sig)
                time.sleep(0.5)
            except ProcessLookupError:
                break
    return 1 if failed else 0


def one_call(calls, from_page, n, setup, profile, secs):
    until = time.monotonic() + secs
    _, answer = from_page("/next", until)
    if answer is None:
        return False, "the browser never asked for a call"
    answer.put("call")
    impostor = not profile
    offer, answer = from_page("/offer", until)
    if offer is None:
        return False, "the browser made no offer"

    ids = (*SIP, *OWN_SIP)
    call_id, tag = f"browser-{n}", f"77{n:02d}"
    ok = calls.request(sip_ua.invite(*ids, to_sip(offer, setup, impostor), call_id, "1", tag))
    if not ok.startswith("SIP/2.0 200"):
        answer.put(None)
        return False, "INVITE answered with " + repr(ok.split("\r\n")[0])
    to_tag = sip_ua.parse_to_tag(ok.encode())
    calls.sip.sendto(sip_ua.ack(*ids, call_id, "1", tag, to_tag), SIP)
    calls.media_to = (SIP[0], int(line(ok, "m=audio ").split(" ")[1]))
    role = line(ok, "a=setup:")
    answer.put(to_browser(offer, ok, calls.outer.getsockname()))

    seen, good = {}, False
    if impostor:
        until = min(until, time.monotonic() + 6)
    while not good:
        body, answer = from_page("/stats", until)
        if body is None and impostor and time.monotonic() >= until:
            return True, f"{role} an impostor: nothing in {json.dumps(seen)}"
        if body is None:
            return False, f"{role} last seen: {json.dumps(seen)}"
        seen = json.loads(body)
        if impostor and seen.get("packets", 0) > 0:
            return False, f"{role} an impostor was sent media: {json.dumps(seen)}"
        good = (seen["connection"] == "connected" and seen.get("srtp", profile) == profile
                and seen.get("packets", 0) >= 100 and seen.get("energy", 0) > 0
                and seen.get("reports", 0) > 0)
        if not good:
            answer.put("go on")

    bye = calls.request(sip_ua.bye(*ids, call_id, "2", tag, to_tag))
    quiet = time.monotonic() + 0.3
    while time.monotonic() < quiet:
        calls.carry(0.01)
    calls.from_wave, quiet = 0, time.monotonic() + 1
    while time.monotonic() < quiet:
        calls.carry(0.01)
    answer.put("enough")
    calls.browser = calls.media_to = None
    if not bye.startswith("SIP/2.0 200"):
        return False, "BYE was not answered"
    if calls.from_wave:
        return False, f"{calls.from_wave} datagrams in the second after BYE"
    return True, f"{role} {json.dumps(seen)}"


if __name__ == "__main__":
    sys.exit(main())
