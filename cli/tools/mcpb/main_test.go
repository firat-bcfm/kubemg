package main

import (
	"archive/zip"
	"bytes"
	"debug/macho"
	"encoding/binary"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// thin is the smallest thing that reads as a macOS binary.
func thin(cpu, subtype uint32, body string) []byte {
	var out bytes.Buffer
	_ = binary.Write(&out, binary.LittleEndian, []uint32{machoMagic, cpu, subtype, 2, 0, 0, 0, 0})
	out.WriteString(body)
	return out.Bytes()
}

func TestTheUniversalBinaryHoldsBothUnchanged(t *testing.T) {
	amd, arm := thin(cpuAMD64, 3, strings.Repeat("a", 20000)), thin(cpuARM64, 0, "bb")
	joined, err := universal(amd, arm)
	if err != nil {
		t.Fatal(err)
	}
	fat, err := macho.NewFatFile(bytes.NewReader(joined))
	if err != nil {
		t.Fatal(err)
	}
	if len(fat.Arches) != 2 || fat.Arches[0].Cpu != macho.CpuAmd64 || fat.Arches[1].Cpu != macho.CpuArm64 {
		t.Fatalf("%+v", fat.Arches)
	}
	for i, want := range [][]byte{amd, arm} {
		arch := fat.Arches[i]
		if arch.Offset%(1<<sliceAlign) != 0 || !bytes.Equal(joined[arch.Offset:arch.Offset+arch.Size], want) {
			t.Errorf("slice %d: %+v", i, arch.FatArchHeader)
		}
	}
	if _, err := universal(arm, amd); err == nil {
		t.Error("took the binaries the wrong way round")
	}
}

func TestTheExtensionStartsTheBridge(t *testing.T) {
	var first, second bytes.Buffer
	for _, out := range []*bytes.Buffer{&first, &second} {
		if err := pack(out, "1.2.3", []byte("mac"), []byte("win")); err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(first.Bytes(), second.Bytes()) {
		t.Error("the same binaries packed to different files")
	}
	archive, err := zip.NewReader(bytes.NewReader(first.Bytes()), int64(first.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]*zip.File{}
	for _, file := range archive.File {
		files[file.Name] = file
	}
	reader, err := files["manifest.json"].Open()
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(reader)
	var about struct {
		Version string `json:"version"`
		Server  struct {
			Entry  string `json:"entry_point"`
			Config struct {
				Command   string            `json:"command"`
				Args      []string          `json:"args"`
				Env       map[string]string `json:"env"`
				Overrides map[string]struct {
					Command string `json:"command"`
				} `json:"platform_overrides"`
			} `json:"mcp_config"`
		} `json:"server"`
		UserConfig map[string]any `json:"user_config"`
	}
	if err := json.Unmarshal(body, &about); err != nil {
		t.Fatal(err)
	}
	config := about.Server.Config
	for _, command := range []string{"${__dirname}/" + about.Server.Entry, config.Command, config.Overrides["win32"].Command} {
		file := files[strings.TrimPrefix(command, "${__dirname}/")]
		if file == nil || file.Mode().Perm() != 0o755 {
			t.Errorf("%s is not a file that runs", command)
		}
	}
	if about.Version != "1.2.3" || len(config.Args) != 1 || config.Args[0] != "mcp" {
		t.Errorf("%s", body)
	}
	if config.Env["KUBEMG_SERVER"] != "${user_config.server}" || about.UserConfig["server"] == nil {
		t.Errorf("the address is asked for and not used: %s", body)
	}
}

// The registry refuses a longer description, and a client refuses a file whose
// hash is not the one listed.
func TestTheListingNamesTheFileItWasMadeFrom(t *testing.T) {
	body, err := serverJSON("1.2.3", "kubemg_1.2.3.mcpb", []byte("packed"))
	if err != nil {
		t.Fatal(err)
	}
	var listing struct {
		Description string
		Version     string
		Packages    []struct{ Identifier, FileSha256 string }
	}
	if err := json.Unmarshal(body, &listing); err != nil {
		t.Fatal(err)
	}
	if n := len(listing.Description); n == 0 || n > 100 {
		t.Errorf("a description of %d characters", n)
	}
	one := listing.Packages[0]
	if one.Identifier != "https://github.com/kubemg/kubemg/releases/download/v1.2.3/kubemg_1.2.3.mcpb" ||
		one.FileSha256 != "88cb8a087b6e8cebfc9ae5602f5a2159a6bcf923e7f2c56809bcda6cad1727a7" {
		t.Errorf("listing = %s", body)
	}
}
