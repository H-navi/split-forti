// fake-base-script.js - pengganti vpnc-script-win.js untuk pengujian integrasi
// wrapper splitforti-script.js. Menulis snapshot environment ke FAKE_BASE_OUT.
// Tidak mengubah jaringan.

var fakeShell = WScript.CreateObject("WScript.Shell");
var fakeEnv = fakeShell.Environment("Process");
var fakeFso = WScript.CreateObject("Scripting.FileSystemObject");

var fakeOut = fakeEnv("FAKE_BASE_OUT");
if (fakeOut) {
    var f = fakeFso.CreateTextFile(fakeOut, true, false);
    var keys = [
        "reason",
        "CISCO_SPLIT_INC",
        "INTERNAL_IP4_MTU",
        "INTERNAL_IP4_DNS",
        "INTERNAL_IP6_ADDRESS",
        "INTERNAL_IP6_DNS",
        "CISCO_SPLIT_EXC",
        "CISCO_IPV6_SPLIT_INC",
        "TUNDEV",
        "TUNIDX",
        "VPNGATEWAY",
        "INTERNAL_IP4_ADDRESS",
        "INTERNAL_IP4_NETMASK"
    ];
    for (var i = 0; i < keys.length; i++) {
        f.Write(keys[i] + "=" + fakeEnv(keys[i]) + "\r\n");
    }
    var count = parseInt(fakeEnv("CISCO_SPLIT_INC"), 10) || 0;
    for (var r = 0; r < count; r++) {
        f.Write(
            "ROUTE_" + r + "=" +
            fakeEnv("CISCO_SPLIT_INC_" + r + "_ADDR") + "/" +
            fakeEnv("CISCO_SPLIT_INC_" + r + "_MASKLEN") + "/" +
            fakeEnv("CISCO_SPLIT_INC_" + r + "_MASK") + "\r\n"
        );
    }
    f.Write("CISCO_SPLIT_EXC_0_ADDR=" + fakeEnv("CISCO_SPLIT_EXC_0_ADDR") + "\r\n");
    f.Write("CISCO_SPLIT_INC_0_ADDR=" + fakeEnv("CISCO_SPLIT_INC_0_ADDR") + "\r\n");
    f.Close();
}

var fakeQuit = fakeEnv("FAKE_BASE_QUIT");
if (fakeQuit !== "") {
    WScript.Quit(parseInt(fakeQuit, 10));
}
