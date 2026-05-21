"""
Reqable Forwarder — Dear PyGui UI
"""
import socket, threading, subprocess, time, os, json
import dearpygui.dearpygui as dpg

CONFIG_PATH = os.path.join(os.path.dirname(__file__), "fwd_config.json")

DEFAULT_CFG = {
    "listen": {"host": "10.225.250.24", "port": 8088},
    "reqable": {"host": "10.225.250.24", "port": 9000},
    "adb": "adb", "device": "",
    "target_app": "com.moutai.mall",
    "skip_snis": [],
}

def load_cfg():
    try:
        with open(CONFIG_PATH) as f:
            d = json.load(f)
        for k in DEFAULT_CFG:
            if k in d: DEFAULT_CFG[k] = d[k]
        return True
    except:
        return False

def save_cfg():
    try:
        with open(CONFIG_PATH, "w") as f:
            json.dump(CFG, f, indent=2)
    except: pass

load_cfg()
CFG = dict(DEFAULT_CFG)
server_socket = None; server_running = False

# ===== Core (unchanged) =====
def adb(cmd, root=True):
    args = [CFG["adb"]];
    if CFG.get("device"): args += ["-s", CFG["device"]]
    args += ["shell"]
    if root:
        args += ["su", "-c", cmd]
    else:
        args += [cmd]
    r = subprocess.run(args, capture_output=True, text=True, timeout=15)
    return (r.stdout or r.stderr).strip()

def adb_raw(*args):
    cmd = [CFG["adb"]]
    if CFG.get("device"): cmd += ["-s", CFG["device"]]
    cmd += list(args)
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    return (r.stdout or r.stderr).strip()

def list_devices():
    out = adb_raw("devices")
    return [l.split()[0] for l in out.split("\n") if "\tdevice" in l and "List" not in l]

def get_iptables():
    out = adb("iptables -t nat -L OUTPUT -n")
    return [l.strip() for l in out.split("\n") if "DNAT" in l or "Chain" in l]

def extract_sni(data):
    if len(data) < 44 or data[0] != 0x16: return ""
    rec_len = int.from_bytes(data[3:5], 'big')
    if rec_len + 5 > len(data): rec_len = len(data) - 5
    rec = data[5:5+rec_len]
    if len(rec) < 38 or rec[0] != 0x01: return ""
    pos = 1 + 3 + 2 + 32
    if pos >= len(rec): return ""
    sid_len = rec[pos]; pos += 1 + sid_len
    if pos + 2 > len(rec): return ""
    cs_len = int.from_bytes(rec[pos:pos+2], 'big'); pos += 2 + cs_len
    if pos >= len(rec): return ""
    cm_len = rec[pos]; pos += 1 + cm_len
    if pos + 2 > len(rec): return ""
    ext_len = int.from_bytes(rec[pos:pos+2], 'big'); pos += 2
    end = min(pos + ext_len, len(rec))
    while pos + 4 <= end:
        ext_type = int.from_bytes(rec[pos:pos+2], 'big')
        e_len = int.from_bytes(rec[pos+2:pos+4], 'big'); pos += 4
        if ext_type == 0x0000 and pos + 5 <= end:
            pos += 2; name_type = rec[pos]; pos += 1
            name_len = int.from_bytes(rec[pos:pos+2], 'big'); pos += 2
            if name_type == 0 and pos + name_len <= end:
                return rec[pos:pos+name_len].decode('ascii', errors='ignore')
        pos += e_len
    return ""

def pipe(src, dst):
    try:
        while True:
            d = src.recv(32768)
            if not d: break
            dst.sendall(d)
    except: pass

def handle(client):
    peer = client.getpeername()
    try: data = client.recv(16384)
    except: client.close(); return
    if not data or data[0] != 0x16: client.close(); return
    host = extract_sni(data)
    if not host: client.close(); return
    skip = set(CFG.get("skip_snis", []))
    if host in skip:
        log(f"[PASS] {peer[0]}:{peer[1]} -> {host}")
        try:
            remote = socket.create_connection((host, 443), 10)
            remote.sendall(data)
            t1 = threading.Thread(target=pipe, args=(client, remote), daemon=True); t1.start()
            pipe(remote, client)
        except: pass
        finally:
            try: client.close()
            except: pass
        return
    log(f"[FWD] {peer[0]}:{peer[1]} -> {host}")
    try:
        rh = CFG["reqable"]
        up = socket.create_connection((rh["host"], rh["port"]), 5)
        up.send(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        resp = up.recv(4096)
        if b"200" not in resp:
            log(f"  Reqable: {resp.decode(errors='replace').strip()[:80]}")
            up.close(); client.close(); return
        up.sendall(data)
        t1 = threading.Thread(target=pipe, args=(client, up), daemon=True); t1.start()
        pipe(up, client)
    except Exception as e:
        log(f"  err: {e}")
    finally:
        try: client.close()
        except: pass

_log = []
if _log_loaded := load_cfg():
    pass  # config loaded, log at startup
def log(msg):
    t = time.strftime("%H:%M:%S")
    _log.append(f"[{t}] {msg}")
    if len(_log) > 400: _log[:] = _log[-300:]

def start_server():
    global server_socket, server_running
    L = CFG["listen"]
    server_socket = socket.socket()
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((L["host"], L["port"]))
    server_socket.listen(128)
    server_running = True
    log(f"[SRV] {L['host']}:{L['port']}")
    while server_running:
        try:
            server_socket.settimeout(1)
            c, _ = server_socket.accept()
            threading.Thread(target=handle, args=(c,), daemon=True).start()
        except socket.timeout: continue
        except: break

def stop_server():
    global server_running
    server_running = False
    if server_socket:
        try: server_socket.close()
        except: pass

# ===== UI Helpers =====
def _rm_skip(sender, app_data, user_data):
    host = user_data
    if host in CFG["skip_snis"]:
        CFG["skip_snis"].remove(host)
        parent = dpg.get_item_parent(sender)
        dpg.delete_item(parent)
        save_cfg()

def _render_skip():
    if dpg.does_item_exist("skip_list"):
        dpg.delete_item("skip_list")
    dpg.add_group(tag="skip_list", parent="main")
    for s in CFG["skip_snis"]:
        with dpg.group(horizontal=True, parent="skip_list"):
            dpg.add_text(s)
            dpg.add_button(label="X", callback=_rm_skip, user_data=s)

def _add_skip_cb():
    v = dpg.get_value("skip_input").strip()
    if v and v not in CFG["skip_snis"]:
        CFG["skip_snis"].append(v)
        dpg.set_value("skip_input", "")
        _render_skip()
        save_cfg()

# ===== DPG Callbacks =====
def refresh_devices():
    log("[ADB] scanning devices...")
    devs = list_devices()
    dpg.configure_item("dev", items=devs)
    if devs: dpg.set_value("dev", devs[0])
    log(f"[ADB] found {len(devs)} device(s)")

def update_iptables(silent=False):
    rules = get_iptables()
    dpg.set_value("rules", "\n".join(rules) if rules else "(no rules)")
    if not silent:
        log(f"[ADB] iptables: {len(rules)} rule(s)")

def update_log():
    dpg.set_value("log", "\n".join(_log[-200:]))

def start_clicked():
    req = dpg.get_value("req").strip()
    try:
        h, p = req.split(":")
        CFG["reqable"] = {"host": h.strip(), "port": int(p.strip())}
    except:
        log("[!] Invalid Reqable address"); return
    CFG["device"] = dpg.get_value("dev")
    log(f"[ADB] querying UID for {CFG['target_app']}...")
    uid = adb(f"stat -c %u /data/data/{CFG['target_app']}")
    if not uid or not uid.isdigit():
        log("[!] App not found"); return
    log(f"[ADB] UID={uid}, setting up DNAT...")
    adb("iptables -t nat -F OUTPUT")
    adb(f"iptables -t nat -A OUTPUT -p tcp -m owner --uid-owner {uid} --dport 443 -j DNAT --to-destination {CFG['listen']['host']}:{CFG['listen']['port']}")
    log(f"[IPTABLES] DNAT UID={uid} :443 -> {CFG['listen']['host']}:{CFG['listen']['port']}")
    save_cfg()
    threading.Thread(target=start_server, daemon=True).start()
    time.sleep(0.3)
    dpg.configure_item("start_btn", enabled=False)
    dpg.configure_item("stop_btn", enabled=True)
    dpg.set_value("status_text", "RUNNING")
    dpg.configure_item("status_text", color=(80, 220, 100))

def stop_clicked():
    log("[ADB] flushing iptables...")
    stop_server()
    adb("iptables -t nat -F OUTPUT")
    log("[IPTABLES] rules cleared, server stopped")
    dpg.configure_item("start_btn", enabled=True)
    dpg.configure_item("stop_btn", enabled=False)
    dpg.set_value("status_text", "STOPPED")
    dpg.configure_item("status_text", color=(220, 70, 70))


# ===== Brutalist UI =====
dpg.create_context()

# Font: Microsoft YaHei
FP = None
for p in ["C:/Windows/Fonts/msyh.ttc","C:/Windows/Fonts/simhei.ttf"]:
    if __import__("os").path.exists(p): FP = p; break
if FP:
    with dpg.font_registry():
        with dpg.font(FP,15) as f:
            dpg.add_font_range(0x0020,0x00FF)
            dpg.add_font_range(0x4E00,0x9FFF)
    dpg.bind_font(f)

dpg.create_viewport(title="REQABLE FORWARDER",width=1000,height=780,min_width=820,min_height=600)

# Colors: gunmetal + terminal green
BG=(22,24,31); S=(28,30,38); TX=(200,205,215); MT=(105,110,120)
GR=(40,220,115); GD=(22,140,65); AM=(255,165,45); RD=(235,55,50); RDD=(175,32,28)

with dpg.theme() as T:
    with dpg.theme_component(dpg.mvAll):
        for k,c in [(dpg.mvThemeCol_WindowBg,BG),(dpg.mvThemeCol_FrameBg,S),(dpg.mvThemeCol_Text,TX),
                     (dpg.mvThemeCol_TextDisabled,MT),(dpg.mvThemeCol_Border,(40,43,52)),
                     (dpg.mvThemeCol_Button,GD),(dpg.mvThemeCol_ButtonHovered,GR),
                     (dpg.mvThemeCol_ButtonActive,(15,90,40))]:
            dpg.add_theme_color(k,c,category=dpg.mvThemeCat_Core)
        dpg.add_theme_style(dpg.mvStyleVar_FrameRounding,0,category=dpg.mvThemeCat_Core)
        dpg.add_theme_style(dpg.mvStyleVar_WindowRounding,0,category=dpg.mvThemeCat_Core)
        dpg.add_theme_style(dpg.mvStyleVar_FramePadding,10,8,category=dpg.mvThemeCat_Core)
        dpg.add_theme_style(dpg.mvStyleVar_ItemSpacing,12,10,category=dpg.mvThemeCat_Core)
        dpg.add_theme_style(dpg.mvStyleVar_WindowPadding,20,20,category=dpg.mvThemeCat_Core)
dpg.bind_theme(T)

with dpg.theme() as TS:
    with dpg.theme_component(dpg.mvButton):
        dpg.add_theme_color(dpg.mvThemeCol_Button,RDD)
        dpg.add_theme_color(dpg.mvThemeCol_ButtonHovered,RD)

with dpg.theme() as TL:
    with dpg.theme_component(dpg.mvInputText):
        dpg.add_theme_color(dpg.mvThemeCol_FrameBg,(6,8,14))
        dpg.add_theme_color(dpg.mvThemeCol_Text,(155,235,175))

with dpg.window(tag="main",no_title_bar=True,no_move=True,no_resize=True,no_close=True):
    with dpg.group(horizontal=True):
        dpg.add_text("REQABLE FORWARDER")
        dpg.add_spacer()
        dpg.add_text("OFFLINE",tag="status_text",color=RD)
    dpg.add_separator()
    dpg.add_spacer(height=8)

    with dpg.group(horizontal=True):
        with dpg.child_window(width=340,height=300):
            dpg.add_text("ADB DEVICE",color=AM)
            with dpg.group(horizontal=True):
                dpg.add_combo(tag="dev",width=230)
                dpg.add_button(label="SCAN",width=50,callback=refresh_devices)
            dpg.add_text("REQABLE PROXY",color=AM)
            dpg.add_input_text(tag="req",default_value="10.225.250.24:9000",width=280)
            dpg.add_text("SKIP DOMAINS",color=AM)
            with dpg.group(horizontal=True):
                dpg.add_input_text(tag="skip_input",width=210,hint="domain...")
                dpg.add_button(label="+",width=30,callback=_add_skip_cb)
            dpg.add_group(tag="skip_list")
            _render_skip()
        with dpg.child_window(width=260,height=300):
            with dpg.group(horizontal=True):
                dpg.add_text("IPTABLES",color=AM)
                dpg.add_button(label="R",width=25,callback=lambda:(update_iptables(),update_log()))
            dpg.add_input_text(tag="rules",default_value="(scan)",multiline=True,readonly=True,height=-1,width=-1)
        with dpg.child_window(width=280,height=300):
            dpg.add_text("CONTROL",color=AM)
            dpg.add_spacer(height=6)
            dpg.add_button(label="START",tag="start_btn",width=240,height=50,callback=start_clicked)
            dpg.add_spacer(height=6)
            dpg.add_button(label="STOP",tag="stop_btn",width=240,height=50,callback=stop_clicked,enabled=False)
            dpg.bind_item_theme("stop_btn",TS)

    dpg.add_spacer(height=6)
    dpg.add_separator()
    dpg.add_text("TRAFFIC LOG",color=AM)
    dpg.add_input_text(tag="log",default_value="",multiline=True,readonly=True,height=-1,width=-1)
    dpg.bind_item_theme("log",TL)

dpg.set_primary_window("main",True)

with dpg.handler_registry():
    dpg.add_key_press_handler(dpg.mvKey_Escape,callback=lambda:dpg.stop_dearpygui())

def timer_update():
    update_iptables(silent=True)
    update_log()

refresh_devices()
update_iptables()

dpg.setup_dearpygui()
dpg.show_viewport()
frame=0
while dpg.is_dearpygui_running():
    frame+=1
    if frame%120==0: timer_update()
    dpg.render_dearpygui_frame()
dpg.destroy_context()
