package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Installing for Remote Desktop needs administrator rights, so the window starts this exe again
// elevated (one UAC prompt) and waits for it: -install-rd DOMAIN for this folder's certificate, or
// -install-rd - -bundle FILE for picked files (see certfiles.go). That copy turns the certificate and
// key into a .pfx with a one-time password, the form Windows installs, has PowerShell import it and
// set up Remote Desktop, and writes what happened to a file the window then shows.

type shellExecuteInfo struct {
	size      uint32
	mask      uint32
	hwnd      uintptr
	verb      *uint16
	file      *uint16
	params    *uint16
	dir       *uint16
	show      int32
	instApp   uintptr
	idList    uintptr
	class     *uint16
	keyClass  uintptr
	hotKey    uint32
	iconOrMon uintptr
	process   windows.Handle
}

var pShellExecuteEx = windows.NewLazySystemDLL("shell32.dll").NewProc("ShellExecuteExW")

// runElevatedInstall starts the elevated copy with args and shows what it did.
func runElevatedInstall(args []string) bool {
	res, err := os.CreateTemp("", "ssl-certificate-rd-*.txt")
	if err != nil {
		say("Failed: %v", err)
		return false
	}
	res.Close()
	defer os.Remove(res.Name())
	exe, _ := os.Executable()
	all := append(args, "-result", res.Name())
	if staging {
		all = append([]string{"-staging"}, all...)
	}
	var quoted []string
	for _, a := range all {
		quoted = append(quoted, windows.EscapeArg(a))
	}
	say("Asking for administrator rights…")
	verb, _ := windows.UTF16PtrFromString("runas")
	file, _ := windows.UTF16PtrFromString(exe)
	params, _ := windows.UTF16PtrFromString(strings.Join(quoted, " "))
	const seeNoCloseProcess, seeNoAsync, swHide = 0x40, 0x100, 0
	sei := shellExecuteInfo{mask: seeNoCloseProcess | seeNoAsync, verb: verb, file: file, params: params, show: swHide}
	sei.size = uint32(unsafe.Sizeof(sei))
	if r, _, err := pShellExecuteEx.Call(uintptr(unsafe.Pointer(&sei))); r == 0 {
		if errors.Is(err, windows.ERROR_CANCELLED) {
			say("Cancelled at the administrator prompt.")
		} else {
			say("Couldn't start as administrator: %v", err)
		}
		return false
	}
	say("Installing…")
	windows.WaitForSingleObject(sei.process, windows.INFINITE)
	var code uint32
	windows.GetExitCodeProcess(sei.process, &code)
	windows.CloseHandle(sei.process)
	out, _ := os.ReadFile(res.Name())
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			say("%s", l)
		}
	}
	if code != 0 {
		if len(out) == 0 {
			say("Failed (exit %d).", code)
		}
		return false
	}
	return true
}

// installElevated is the elevated copy.
func installElevated(domain, bundleFile, result string) int {
	lines, err := doInstall(domain, bundleFile)
	if err != nil {
		lines = append(lines, "Failed: "+err.Error())
	}
	if result != "" {
		os.WriteFile(result, []byte(strings.Join(lines, "\n")), 0o600)
	}
	if err != nil {
		return 1
	}
	return 0
}

func doInstall(domain, bundleFile string) ([]string, error) {
	var set certSet
	var err error
	if bundleFile != "" {
		set, err = loadSet(bundleFile, "")
	} else {
		var f *found
		if f, err = findCert(domain); err == nil {
			set = f.set
		}
	}
	if err != nil {
		return nil, err
	}

	pw := make([]byte, 24)
	rand.Read(pw)
	pass := base64.RawURLEncoding.EncodeToString(pw)
	pfx, err := toPFX(set, pass)
	if err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp("", "ssl-certificate-*")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	pfxFile := filepath.Join(tmp, "certificate.pfx")
	if err := os.WriteFile(pfxFile, pfx, 0o600); err != nil {
		return nil, err
	}
	var cas []string // each intermediate on its own: Import-Certificate takes one per file
	for i, c := range set.cas {
		p := filepath.Join(tmp, fmt.Sprintf("intermediate%d.cer", i))
		os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}), 0o600)
		cas = append(cas, p)
	}

	script := base64.StdEncoding.EncodeToString(utf16le(installPS1))
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-EncodedCommand", script)
	cmd.Env = append(os.Environ(), "WC_PFX="+pfxFile, "WC_PASS="+pass, "WC_CA="+strings.Join(cas, ";"))
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000} // CREATE_NO_WINDOW
	out, err := cmd.CombinedOutput()
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			lines = append(lines, l)
		}
	}
	if err != nil {
		return lines, fmt.Errorf("PowerShell: %v", err)
	}
	return lines, nil
}

func utf16le(s string) []byte {
	u := windows.StringToUTF16(s)
	b := make([]byte, 0, len(u)*2)
	for _, c := range u[:len(u)-1] {
		b = append(b, byte(c), byte(c>>8))
	}
	return b
}

// installPS1 runs as administrator. It writes one line per step; an error ends it with exit 1.
const installPS1 = `$ErrorActionPreference = 'Stop'
try {
    $pw = ConvertTo-SecureString $env:WC_PASS -AsPlainText -Force
    $cert = Import-PfxCertificate -FilePath $env:WC_PFX -CertStoreLocation Cert:\LocalMachine\My -Password $pw
    "Certificate installed on $env:COMPUTERNAME, valid until $($cert.NotAfter.ToString('d MMM yyyy'))."
    foreach ($ca in ($env:WC_CA -split ';')) {
        if ($ca) { Import-Certificate -FilePath $ca -CertStoreLocation Cert:\LocalMachine\CA | Out-Null }
    }

    # Remote Desktop runs as NETWORK SERVICE, which needs to read the private key: RSA or EC.
    $key = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPrivateKey($cert)
    if (-not $key) { $key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert) }
    if (-not $key) { throw "Windows can't read the certificate's private key." }
    if ($key.PSObject.Properties['Key'] -and $key.Key.UniqueName) {
        $name = $key.Key.UniqueName
        $file = Join-Path $env:ProgramData "Microsoft\Crypto\Keys\$name"
    } else {
        $name = $key.CspKeyContainerInfo.UniqueKeyContainerName
        $file = Join-Path $env:ProgramData "Microsoft\Crypto\RSA\MachineKeys\$name"
    }
    if (-not (Test-Path -LiteralPath $file)) { throw "Couldn't find the private key file ($name)." }
    & icacls.exe $file /grant '*S-1-5-20:R' | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Couldn't give Remote Desktop access to the key (icacls $LASTEXITCODE)." }

    $ts = Get-CimInstance -Namespace root\cimv2\TerminalServices -ClassName Win32_TSGeneralSetting -Filter "TerminalName='RDP-Tcp'"
    Set-CimInstance -InputObject $ts -Property @{ SSLCertificateSHA1Hash = $cert.Thumbprint }
    "Remote Desktop uses it now."

    $old = Get-ChildItem Cert:\LocalMachine\My | Where-Object {
        $_.Subject -eq $cert.Subject -and $_.Thumbprint -ne $cert.Thumbprint -and $_.NotAfter -lt $cert.NotAfter
    }
    foreach ($o in $old) {
        Remove-Item -LiteralPath $o.PSPath
        "Removed the older copy that ran until $($o.NotAfter.ToString('d MMM yyyy'))."
    }
    "Done."
} catch {
    "Failed: $($_.Exception.Message)"
    exit 1
}
`
