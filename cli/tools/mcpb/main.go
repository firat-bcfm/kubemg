// Command mcpb packs the kubemg binaries into a Claude Desktop extension: one
// file that a person opens, or a team's owner uploads once for everybody.
//
//	go run ./tools/mcpb -version 1.2.3 -in DIR -out FILE
//
// DIR holds <os>-<arch>/kubemg[.exe], as the server's image lays them out. It
// is a build tool and ships in nothing.
//
// An extension is a zip with a manifest. The manifest picks a command by
// operating system and cannot pick one by architecture, so the two macOS
// binaries become one universal file, and Windows gets the amd64 binary, which
// Windows on ARM runs too.
package main

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func main() {
	version := flag.String("version", "", "the release this is")
	in := flag.String("in", "", "directory of <os>-<arch>/kubemg binaries")
	out := flag.String("out", "", "the .mcpb file to write")
	flag.Parse()
	if *version == "" || *in == "" || *out == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := build(*version, *in, *out); err != nil {
		fmt.Fprintln(os.Stderr, "mcpb:", err)
		os.Exit(1)
	}
}

func build(version, in, out string) error {
	var read [3][]byte
	for i, path := range []string{"darwin-amd64/kubemg", "darwin-arm64/kubemg", "windows-amd64/kubemg.exe"} {
		data, err := os.ReadFile(filepath.Join(in, path))
		if err != nil {
			return err
		}
		read[i] = data
	}
	mac, err := universal(read[0], read[1])
	if err != nil {
		return err
	}
	var packed bytes.Buffer
	if err := pack(&packed, version, mac, read[2]); err != nil {
		return err
	}
	return os.WriteFile(out, packed.Bytes(), 0o644)
}

const (
	macBinary     = "server/darwin/kubemg"
	windowsBinary = "server/win32/kubemg.exe"
)

func manifest(version string) ([]byte, error) {
	// A source build calls itself "dev"; the manifest wants a version.
	if version[0] < '0' || version[0] > '9' {
		version = "0.0.0-" + version
	}
	body, err := json.MarshalIndent(map[string]any{
		"manifest_version": "0.3",
		"name":             "kubemg",
		"display_name":     "KubeMG",
		"version":          version,
		"description":      "Read your Kubernetes clusters through KubeMG, with your own access and on the record.",
		"long_description": "Ask why a pod is failing, what changed and who changed it. Every read is made as you, within your own KubeMG access, and recorded in the audit trail. Nothing here can change a cluster.\n\n" +
			"You sign in as yourself: ask anything, and the answer gives the one command to run in a terminal.",
		"author":        map[string]string{"name": "KubeMG", "url": "https://github.com/kubemg/kubemg"},
		"repository":    map[string]string{"type": "git", "url": "https://github.com/kubemg/kubemg"},
		"documentation": "https://kubemg.readthedocs.io/en/latest/access/assistants/",
		"license":       "Apache-2.0",
		"server": map[string]any{
			"type":        "binary",
			"entry_point": macBinary,
			"mcp_config": map[string]any{
				"command": "${__dirname}/" + macBinary,
				"args":    []string{"mcp"},
				"env":     map[string]string{"KUBEMG_SERVER": "${user_config.server}"},
				"platform_overrides": map[string]any{
					"win32": map[string]any{"command": "${__dirname}/" + windowsBinary},
				},
			},
		},
		// The tools are the server's, and arrive with it.
		"tools_generated": true,
		"compatibility":   map[string]any{"platforms": []string{"darwin", "win32"}},
		"user_config": map[string]any{
			"server": map[string]any{
				"type":        "string",
				"title":       "KubeMG address",
				"description": "Like https://kubemg.example.com",
				"required":    true,
			},
		},
	}, "", "  ")
	return append(body, '\n'), err
}

func pack(w io.Writer, version string, mac, windows []byte) error {
	about, err := manifest(version)
	if err != nil {
		return err
	}
	archive := zip.NewWriter(w)
	for _, file := range []struct {
		name string
		mode os.FileMode
		data []byte
	}{
		{"manifest.json", 0o644, about},
		// The mode travels in the zip, and is what makes the file run.
		{macBinary, 0o755, mac},
		{windowsBinary, 0o755, windows},
	} {
		// No modification time: the same binaries pack to the same bytes.
		header := &zip.FileHeader{Name: file.name, Method: zip.Deflate}
		header.SetMode(file.mode)
		entry, err := archive.CreateHeader(header)
		if err != nil {
			return err
		}
		if _, err := entry.Write(file.data); err != nil {
			return err
		}
	}
	return archive.Close()
}

const (
	fatMagic    = 0xcafebabe
	machoMagic  = 0xfeedfacf
	cpuAMD64    = 0x01000007
	cpuARM64    = 0x0100000c
	sliceAlign  = 14 // a power of two: 16 KB, the page size on Apple silicon
	fatHeader   = 8
	fatArchSize = 20
)

// universal joins two macOS binaries into the one file macOS picks from, as
// lipo does. Each stays byte for byte as it was built, signature included.
func universal(amd64, arm64 []byte) ([]byte, error) {
	slices := []struct {
		cpu  uint32
		data []byte
	}{{cpuAMD64, amd64}, {cpuARM64, arm64}}
	var out bytes.Buffer
	_ = binary.Write(&out, binary.BigEndian, []uint32{fatMagic, uint32(len(slices))})
	offset := align(fatHeader + fatArchSize*len(slices))
	for _, slice := range slices {
		if len(slice.data) < 12 || binary.LittleEndian.Uint32(slice.data) != machoMagic ||
			binary.LittleEndian.Uint32(slice.data[4:]) != slice.cpu {
			return nil, fmt.Errorf("not a macOS binary for CPU %#x", slice.cpu)
		}
		_ = binary.Write(&out, binary.BigEndian, []uint32{slice.cpu, binary.LittleEndian.Uint32(slice.data[8:]),
			uint32(offset), uint32(len(slice.data)), sliceAlign})
		offset = align(offset + len(slice.data))
	}
	for _, slice := range slices {
		out.WriteString(strings.Repeat("\x00", align(out.Len())-out.Len()))
		out.Write(slice.data)
	}
	return out.Bytes(), nil
}

func align(n int) int {
	const size = 1 << sliceAlign
	return (n + size - 1) / size * size
}
