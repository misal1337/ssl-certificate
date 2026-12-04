package main

// Updates from GitHub. The app checks once, a few seconds after it starts, and says nothing unless a
// newer release is out: then the update button (top right) gets a dot and the log says so. Clicking it
// downloads the new exe, checks it against the SHA-256 digest GitHub lists for it, swaps it in for this
// one and starts it. Clicking it with no newer release known checks again.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"ssl-certificate/internal/winmenu"
)

const (
	repo      = "misal1337/ssl-certificate"
	assetName = "SSL.Certificate.exe"
)

type release struct {
	tag, url, digest string
}

var (
	updMu    sync.Mutex
	updFound *release // a newer release, once a check found one
)

var httpClient = &http.Client{Timeout: 60 * time.Second}

func latestRelease() (*release, error) {
	req, _ := http.NewRequest("GET", "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "SSL-Certificate/"+version)
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, errors.New("couldn't reach GitHub")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub answered %d", resp.StatusCode)
	}
	var r struct {
		Tag    string `json:"tag_name"`
		Assets []struct {
			Name   string `json:"name"`
			URL    string `json:"url"`
			Digest string `json:"digest"`
		} `json:"assets"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, errors.New("GitHub's answer didn't make sense")
	}
	rel := &release{tag: strings.TrimPrefix(r.Tag, "v")}
	for _, a := range r.Assets {
		if strings.EqualFold(a.Name, assetName) {
			rel.url, rel.digest = a.URL, strings.TrimPrefix(a.Digest, "sha256:")
		}
	}
	return rel, nil
}

// newer reports whether version a is above b ("1.10" > "1.9").
func newer(a, b string) bool {
	pa, pb := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}
		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// checkUpdate asks GitHub for the newest release. quiet keeps "up to date" and errors out of the log.
func checkUpdate(quiet bool) {
	rel, err := latestRelease()
	switch {
	case err != nil:
		if !quiet {
			say("Couldn't check for updates: %v", err)
		}
	case newer(rel.tag, version) && rel.url != "":
		updMu.Lock()
		updFound = rel
		updMu.Unlock()
		winmenu.SetUpdateAvailable(true)
		say("Version %s is out: click the download button at the top right to update.", rel.tag)
	default:
		if !quiet {
			say("SSL Certificate is up to date (v%s).", version)
		}
	}
}

// doUpdate is the update button: it checks again, or installs the newer release found.
func doUpdate() {
	updMu.Lock()
	rel := updFound
	updMu.Unlock()
	if rel == nil {
		say("Checking for updates…")
		checkUpdate(false)
		return
	}
	say("Downloading version %s…", rel.tag)
	if err := installUpdate(rel); err != nil {
		say("Couldn't update: %v", err)
		return
	}
	os.Exit(0) // the new copy is starting
}

// installUpdate downloads the release's exe, checks it and puts it in place of this one, then starts it.
func installUpdate(rel *release) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	// The API's asset address, not the browser one: after a release is replaced, the browser address can
	// serve the old file for a while.
	req, _ := http.NewRequest("GET", rel.url, nil)
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "SSL-Certificate/"+version)
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return errors.New("the download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("the download failed (%d)", resp.StatusCode)
	}
	tmp := exe + ".new"
	f, err := os.Create(tmp)
	if err != nil {
		return errors.New("can't write next to the app: " + err.Error())
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), resp.Body)
	f.Close()
	if err != nil {
		os.Remove(tmp)
		return errors.New("the download was cut off")
	}
	if rel.digest == "" || !strings.EqualFold(hex.EncodeToString(h.Sum(nil)), rel.digest) {
		os.Remove(tmp)
		return errors.New("the downloaded file doesn't match the release's SHA-256")
	}
	old := exe + ".old"
	os.Remove(old)
	if err := os.Rename(exe, old); err != nil {
		os.Remove(tmp)
		return errors.New("can't replace the app: " + err.Error())
	}
	if err := os.Rename(tmp, exe); err != nil {
		os.Rename(old, exe)
		return errors.New("can't replace the app: " + err.Error())
	}
	args := []string{"-updated"}
	if staging {
		args = append(args, "-staging")
	}
	if err := exec.Command(exe, args...).Start(); err != nil {
		os.Remove(exe)
		os.Rename(old, exe)
		return errors.New("the new version didn't start")
	}
	return nil
}

// afterUpdate runs in the copy an update started: it removes the old exe once the old copy has gone.
func afterUpdate() {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	for i := 0; i < 50; i++ {
		if err := os.Remove(exe + ".old"); err == nil || errors.Is(err, os.ErrNotExist) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}
