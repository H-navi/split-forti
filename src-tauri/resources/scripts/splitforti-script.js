// splitforti-script.js - wrapper vpnc-script-win.js untuk split tunnel OpenConnect.
//
// Dijalankan oleh openconnect lewat cscript.exe. Untuk reason=connect:
//   1. membuang split include/exclude dan variabel IPv6 dari server;
//   2. membaca rute split dari SPLITFORTI_ROUTES_FILE (satu CIDR per baris);
//   3. menambahkan DNS server IPv4 dari VPN sebagai rute /32;
//   4. memasang rute dummy 192.0.2.1/32 bila tidak ada rute efektif agar
//      vpnc-script-win.js tidak diam-diam memasang default route (full tunnel);
//   5. membatasi MTU ke SPLITFORTI_MTU (default 1354);
//   6. menulis berkas info sesi (SPLITFORTI_INFO_FILE);
//   7. menghapus DNS global VPN (opsional SPLITFORTI_KEEP_DNS=1), lalu eval
//      vpnc-script-win.js bawaan dengan environment yang sudah ditimpa.
//
// JScript (ECMAScript 3): hindari const/let/trim/Array.indexOf/JSON.

var sfShell = WScript.CreateObject("WScript.Shell");
var sfEnv = sfShell.Environment("Process");
var sfFso = WScript.CreateObject("Scripting.FileSystemObject");
var sfHere = sfFso.GetParentFolderName(WScript.ScriptFullName);
var sfBase = sfEnv("SPLITFORTI_BASE_SCRIPT");
if (!sfBase) {
    var sfRoot = sfFso.GetParentFolderName(sfHere);
    sfBase = sfRoot + "\\openconnect\\vpnc-script-win.js";
}

function sfTrim(s) {
    return String(s).replace(/^\s+|\s+$/g, "");
}

function sfUnset(name) {
    try { sfEnv.Remove(name); } catch (e) {}
}

function sfSet(name, value) {
    sfEnv(name) = String(value);
}

function sfIsIpv4(s) {
    var parts = String(s).split(".");
    if (parts.length !== 4) return false;
    for (var i = 0; i < 4; i++) {
        if (!/^\d{1,3}$/.test(parts[i])) return false;
        var n = parseInt(parts[i], 10);
        if (isNaN(n) || n < 0 || n > 255) return false;
    }
    return true;
}

function sfMask(len) {
    var parts = [];
    for (var i = 0; i < 4; i++) {
        var bits = Math.min(8, Math.max(0, len - 8 * i));
        parts.push(256 - Math.pow(2, 8 - bits));
    }
    return parts.join(".");
}

function sfWriteInfo(reason, routeCount, dummy, mtu, dnsList, errorMsg) {
    var infoFile = sfEnv("SPLITFORTI_INFO_FILE");
    if (!infoFile) return;
    var f = null;
    try {
        f = sfFso.CreateTextFile(infoFile, true, false);
    } catch (e) {
        WScript.echo("SplitForti: gagal membuka berkas info '" + infoFile + "': " + e.message);
        return;
    }
    try {
        f.Write("version=1\r\n");
        f.Write("reason=" + reason + "\r\n");
        f.Write("tundev=" + sfEnv("TUNDEV") + "\r\n");
        f.Write("tunidx=" + sfEnv("TUNIDX") + "\r\n");
        f.Write("vpngateway=" + sfEnv("VPNGATEWAY") + "\r\n");
        f.Write("internal_ip4_address=" + sfEnv("INTERNAL_IP4_ADDRESS") + "\r\n");
        f.Write("internal_ip4_netmask=" + sfEnv("INTERNAL_IP4_NETMASK") + "\r\n");
        f.Write("internal_ip4_dns=" + dnsList + "\r\n");
        f.Write("internal_ip4_mtu=" + mtu + "\r\n");
        f.Write("route_count=" + routeCount + "\r\n");
        f.Write("dummy_route=" + (dummy ? "1" : "0") + "\r\n");
        if (errorMsg) {
            f.Write("error=" + errorMsg + "\r\n");
        }
        f.Close();
    } catch (e2) {
        try { f.Close(); } catch (e3) {}
    }
}

function sfEvalBase() {
    if (!sfFso.FileExists(sfBase)) {
        WScript.echo("SplitForti: skrip dasar tidak ditemukan: " + sfBase);
        WScript.Quit(1);
    }
    var bf = sfFso.OpenTextFile(sfBase, 1);
    var src = bf.ReadAll();
    bf.Close();
    eval(src);
}

var sfReason = sfEnv("reason");

// Selain connect (pre-init/disconnect): teruskan ke skrip bawaan tanpa menimpa
// environment dari openconnect.
if (sfReason != "connect") {
    sfEvalBase();
    WScript.Quit(0);
}

// --- 1. Bersihkan variabel server yang tidak boleh dipakai ---
var sfOld6 = parseInt(sfEnv("CISCO_IPV6_SPLIT_INC"), 10) || 0;
for (var i6 = 0; i6 < sfOld6; i6++) {
    sfUnset("CISCO_IPV6_SPLIT_INC_" + i6 + "_ADDR");
    sfUnset("CISCO_IPV6_SPLIT_INC_" + i6 + "_MASKLEN");
}
sfUnset("CISCO_IPV6_SPLIT_INC");
sfUnset("INTERNAL_IP6_ADDRESS");
sfUnset("INTERNAL_IP6_NETMASK");
sfUnset("INTERNAL_IP6_DNS");
sfUnset("INTERNAL_IP6_NBNS");
sfUnset("INTERNAL_IP6_DOMAIN");

var sfOldInc = parseInt(sfEnv("CISCO_SPLIT_INC"), 10) || 0;
for (var i = 0; i < sfOldInc; i++) {
    sfUnset("CISCO_SPLIT_INC_" + i + "_ADDR");
    sfUnset("CISCO_SPLIT_INC_" + i + "_MASK");
    sfUnset("CISCO_SPLIT_INC_" + i + "_MASKLEN");
}
sfUnset("CISCO_SPLIT_INC");

var sfOldExc = parseInt(sfEnv("CISCO_SPLIT_EXC"), 10) || 0;
for (var ix = 0; ix < sfOldExc; ix++) {
    sfUnset("CISCO_SPLIT_EXC_" + ix + "_ADDR");
    sfUnset("CISCO_SPLIT_EXC_" + ix + "_MASK");
    sfUnset("CISCO_SPLIT_EXC_" + ix + "_MASKLEN");
}
sfUnset("CISCO_SPLIT_EXC");

// --- 2. Baca rute split milik pengguna ---
var sfRouteAddr = [];
var sfRouteLen = [];

function sfAddRoute(addr, len) {
    var key = addr + "/" + len;
    for (var j = 0; j < sfRouteLen.length; j++) {
        if (sfRouteAddr[j] + "/" + sfRouteLen[j] == key) return false;
    }
    sfRouteAddr.push(addr);
    sfRouteLen.push(len);
    return true;
}

var sfError = "";
var sfRoutesFile = sfEnv("SPLITFORTI_ROUTES_FILE");
if (!sfRoutesFile || !sfFso.FileExists(sfRoutesFile)) {
    sfError = "routes_file_missing";
} else {
    try {
        var rf = sfFso.OpenTextFile(sfRoutesFile, 1);
        while (!rf.AtEndOfStream) {
            var rawLine = rf.ReadLine();
            if (rawLine === null) break;
            var line = sfTrim(String(rawLine).replace(/#.*/, ""));
            if (!line) continue;
            var m = line.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})\/(\d{1,2})$/);
            if (!m) continue;
            if (!sfIsIpv4(m[1])) continue;
            var len = parseInt(m[2], 10);
            if (isNaN(len) || len < 0 || len > 32) continue;
            sfAddRoute(m[1], len);
        }
        rf.Close();
    } catch (eRead) {
        sfError = "routes_file_read_error";
        sfRouteAddr = [];
        sfRouteLen = [];
    }
}

// --- 3. DNS server VPN: validasi, catat untuk NRPT, tambahkan rute /32 ---
var sfDnsValid = [];
var sfDnsRaw = sfTrim(sfEnv("INTERNAL_IP4_DNS"));
if (sfDnsRaw) {
    var sfDnsTokens = sfDnsRaw.split(/[\s,;]+/);
    for (var d = 0; d < sfDnsTokens.length; d++) {
        var token = sfTrim(sfDnsTokens[d]);
        if (!token || !sfIsIpv4(token)) continue;
        var dup = false;
        for (var q = 0; q < sfDnsValid.length; q++) {
            if (sfDnsValid[q] == token) { dup = true; break; }
        }
        if (dup) continue;
        sfDnsValid.push(token);
        sfAddRoute(token, 32);
    }
}

// --- 4. Hitung rute efektif; dummy route bila kosong ---
var sfEffective = sfRouteAddr.length;
if (sfError) {
    // I/O rute gagal: jangan pernah lanjut sebagai full tunnel.
    sfEffective = 0;
    sfRouteAddr = [];
    sfRouteLen = [];
}
var sfDummy = 0;
if (sfEffective === 0) {
    sfDummy = 1;
    sfRouteAddr = ["192.0.2.1"];
    sfRouteLen = [32];
}

for (var r = 0; r < sfRouteLen.length; r++) {
    sfSet("CISCO_SPLIT_INC_" + r + "_ADDR", sfRouteAddr[r]);
    sfSet("CISCO_SPLIT_INC_" + r + "_MASKLEN", String(sfRouteLen[r]));
    sfSet("CISCO_SPLIT_INC_" + r + "_MASK", sfMask(sfRouteLen[r]));
}
sfSet("CISCO_SPLIT_INC", String(sfRouteLen.length));

// --- 5. MTU: min(server, batas) atau batas bila server tidak mengirim ---
var sfLimit = parseInt(sfEnv("SPLITFORTI_MTU"), 10);
if (isNaN(sfLimit) || sfLimit < 576 || sfLimit > 1500) sfLimit = 1354;
var sfServerMtu = parseInt(sfEnv("INTERNAL_IP4_MTU"), 10);
var sfMtu = sfLimit;
if (!isNaN(sfServerMtu) && sfServerMtu > 0 && sfServerMtu < sfLimit) {
    sfMtu = sfServerMtu;
}
sfSet("INTERNAL_IP4_MTU", String(sfMtu));

// --- 6. DNS global VPN dilepas; DNS internal diurus NRPT ---
if (sfEnv("SPLITFORTI_KEEP_DNS") != "1") {
    sfUnset("INTERNAL_IP4_DNS");
    sfUnset("INTERNAL_IP6_DNS");
}

// --- 7. Tulis info sesi SEBELUM skrip bawaan berjalan ---
sfWriteInfo("connect", sfEffective, sfDummy, sfMtu, sfDnsValid.join(" "), sfError);

if (sfError) {
    // Biarkan backend membaca route_count=0 lalu menghentikan sesi.
    WScript.Quit(1);
}

// --- 8. Jalankan skrip bawaan dengan environment yang sudah ditimpa ---
sfEvalBase();
WScript.Quit(0);
