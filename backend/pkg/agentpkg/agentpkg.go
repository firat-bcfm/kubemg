// Package agentpkg renders the Kubernetes manifests that install a KubeMG Dumb
// Agent into a target cluster.
//
// The manifests are the Kustomize package under base/, embedded into the server
// binary so an installation command never depends on a reachable Git host. That
// directory is a byte-for-byte copy of deploy/kustomize/base/, which is the
// human-facing one; `make manifest-check` fails the build if they drift.
package agentpkg

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
)

//go:embed base/*.yaml
var baseFS embed.FS

// Defaults applied when the server is not configured otherwise.
const (
	DefaultNamespace = "kubemg-system"
	// The fallback when neither the Settings override nor KUBEMG_AGENT_IMAGE
	// names one, so it is what an install command carries on a server nobody
	// has configured. It has to be a tag published as a multi-arch index:
	// the default landing on an arm64 node as ImagePullBackOff would read as a
	// registry fault rather than as a missing platform. Keep it in step with
	// AGENT_VERSION in the Makefile.
	DefaultImage = "ghcr.io/kubemg/kubemg-agent:0.17.4"
	// PackageDir is the directory name inside the rendered archive. It is also
	// what the operator types after `kubectl apply -k`.
	PackageDir = "kubemg-agent"
)

// Placeholders substituted when rendering. They are deliberately loud so an
// unrendered manifest fails obviously rather than installing a broken agent.
const (
	placeholderNamespace = "__AGENT_NAMESPACE__"
	placeholderBastion   = "__BASTION_URL__"
	placeholderToken     = "__CLUSTER_TOKEN__"
	placeholderImage     = "__AGENT_IMAGE__"
	placeholderCA        = "__BASTION_CA__"
	placeholderChecksum  = "__SECRET_CHECKSUM__"
	placeholderPull      = "__IMAGE_PULL_SECRETS__"
)

// applyOrder is the order resources are concatenated into the flat manifest.
// Kustomize sorts for itself, but `kubectl apply -f` does not: the namespace
// has to exist before anything lands in it, and the Secret before the
// Deployment that mounts it.
var applyOrder = []string{
	"namespace.yaml",
	"rbac.yaml",
	"secret.yaml",
	"deployment.yaml",
	"kustomization.yaml",
}

// Options are the per-cluster values baked into a rendered package.
type Options struct {
	// BastionURL is the public base URL of this KubeMG server, the address the
	// agent dials out to.
	BastionURL string
	// ClusterToken is the cluster's registration secret.
	ClusterToken string
	// Namespace and Image fall back to the defaults above when empty.
	Namespace string
	Image     string
	// BastionCA is the PEM the agent must trust to dial the bastion. It is set
	// when KubeMG serves a certificate the agent's system roots do not cover —
	// a self-signed one, typically — and empty otherwise, which the agent reads
	// as "use the system roots".
	BastionCA string
	// ImagePullSecret names a Secret in the agent namespace the kubelet pulls
	// the agent image with, for a mirror that requires authentication. Empty
	// renders no pull secret. KubeMG only names it: the Secret is the
	// operator's to create, because registry credentials are theirs.
	ImagePullSecret string
	// TeamGroups are the names of the KubeMG groups holding a grant on this
	// cluster. Each is added to the agent's impersonator ClusterRole as
	// `kubemg:g:<name>`, beside the fixed groups, so the agent may assert
	// it. Empty renders the package exactly as base/ ships it.
	TeamGroups []string
}

// TeamGroupPrefix is the Kubernetes group a KubeMG group is asserted as, ahead
// of its name. The bastion asserts the same prefix; a test keeps them in step.
const TeamGroupPrefix = "kubemg:g:"

// fixedGroupNames is the line in base/rbac.yaml naming the groups every agent
// may impersonate. A package with team groups widens this line and nothing
// else. It is matched exactly, and a render that cannot find it fails: the
// alternative is a package whose agent silently cannot assert the teams it
// was rendered for.
const fixedGroupNames = `resourceNames: ["kubemg:view", "kubemg:edit", "kubemg:cluster-admin", "kubemg:users", "kubemg:readonly"]`

// dns1123Label is what Kubernetes itself requires of a namespace name. It is
// also what keeps the value inert everywhere it lands unquoted in the
// rendered manifest: no character in this set can open a new YAML document,
// a new mapping key, or a newline.
var dns1123Label = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)

// dns1123Subdomain is what Kubernetes requires of a Secret name, and keeps a
// pull secret's name as inert in the manifest as dns1123Label keeps the
// namespace.
var dns1123Subdomain = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)

// ValidImagePullSecret reports whether name can be a Secret's name. The
// settings route asks it too, so a name is refused where it is typed rather
// than when a package is rendered.
func ValidImagePullSecret(name string) bool {
	return len(name) <= 253 && dns1123Subdomain.MatchString(name)
}

func (o Options) normalize() (Options, error) {
	if strings.TrimSpace(o.BastionURL) == "" {
		return o, fmt.Errorf("bastion URL is required to render an agent package")
	}
	if strings.TrimSpace(o.ClusterToken) == "" {
		return o, fmt.Errorf("cluster registration token is required to render an agent package")
	}
	o.BastionURL = strings.TrimRight(strings.TrimSpace(o.BastionURL), "/")
	o.ClusterToken = strings.TrimSpace(o.ClusterToken)
	o.BastionCA = strings.TrimSpace(o.BastionCA)
	if o.BastionCA != "" {
		// A PEM block ends with a newline; trimming above would otherwise hand
		// the agent something its parser rejects.
		o.BastionCA += "\n"
	}
	o.Namespace = strings.TrimSpace(o.Namespace)
	if o.Namespace == "" {
		o.Namespace = DefaultNamespace
	}
	if !dns1123Label.MatchString(o.Namespace) {
		return o, fmt.Errorf("agent namespace %q is not a valid DNS-1123 label", o.Namespace)
	}
	if o.Image == "" {
		o.Image = DefaultImage
	}
	o.ImagePullSecret = strings.TrimSpace(o.ImagePullSecret)
	if o.ImagePullSecret != "" && !ValidImagePullSecret(o.ImagePullSecret) {
		return o, fmt.Errorf("image pull secret %q is not a valid Secret name", o.ImagePullSecret)
	}
	// A team group name lands in the ClusterRole that bounds what the agent may
	// claim, so it is held to the DNS-1123 label rule here as well as where the
	// group is created: no colon to reach another kubemg: segment with, nothing
	// that needs escaping in YAML.
	teams := make([]string, 0, len(o.TeamGroups))
	for _, name := range o.TeamGroups {
		name = strings.TrimSpace(name)
		if !dns1123Label.MatchString(name) {
			return o, fmt.Errorf("team group %q is not a valid DNS-1123 label", name)
		}
		teams = append(teams, name)
	}
	slices.Sort(teams)
	o.TeamGroups = slices.Compact(teams)
	return o, nil
}

// impersonableGroups renders the resourceNames line for a package: the fixed
// groups, then each team group in order.
func impersonableGroups(teams []string) string {
	if len(teams) == 0 {
		return fixedGroupNames
	}
	names := make([]string, 0, len(teams))
	for _, name := range teams {
		names = append(names, quote(TeamGroupPrefix+name))
	}
	return strings.TrimSuffix(fixedGroupNames, "]") + ", " + strings.Join(names, ", ") + "]"
}

// Render fills the package in for one cluster, returning file name -> content.
// Values are quoted where they land in YAML scalars, so a URL containing a
// colon cannot break the document.
func Render(opts Options) (map[string]string, error) {
	opts, err := opts.normalize()
	if err != nil {
		return nil, err
	}

	entries, err := fs.ReadDir(baseFS, "base")
	if err != nil {
		return nil, fmt.Errorf("read embedded agent package: %w", err)
	}

	replacer := strings.NewReplacer(
		// normalize() already restricts this to a DNS-1123 label, but it is
		// quoted too, the same as every other value below, so the guarantee in
		// the doc comment above holds even if that validation is ever loosened.
		placeholderNamespace, quote(opts.Namespace),
		placeholderBastion, quote(opts.BastionURL),
		placeholderToken, quote(opts.ClusterToken),
		placeholderImage, quote(opts.Image),
		// The CA lands in the Secret's `data`, which is base64 by definition,
		// so it needs no quoting: an empty CA renders as an empty value.
		placeholderCA, base64.StdEncoding.EncodeToString([]byte(opts.BastionCA)),
		placeholderChecksum, quote(secretChecksum(opts)),
		placeholderPull, imagePullSecrets(opts.ImagePullSecret),
	)

	out := make(map[string]string, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		raw, err := fs.ReadFile(baseFS, path.Join("base", entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("read %s: %w", entry.Name(), err)
		}
		rendered := replacer.Replace(string(raw))
		if entry.Name() == "rbac.yaml" && len(opts.TeamGroups) > 0 {
			if strings.Count(rendered, fixedGroupNames) != 1 {
				return nil, fmt.Errorf("rbac.yaml does not carry the agent's group list in the expected form; " +
					"the team groups cannot be added to it")
			}
			rendered = strings.Replace(rendered, fixedGroupNames, impersonableGroups(opts.TeamGroups), 1)
		}
		out[entry.Name()] = rendered
	}
	return out, nil
}

// Manifest renders the package as one apply-able YAML stream. This is what
// `kubectl apply -f <url>` consumes, so the kustomization itself is left out —
// it is not a Kubernetes object.
func Manifest(opts Options) (string, error) {
	files, err := Render(opts)
	if err != nil {
		return "", err
	}

	var buf strings.Builder
	buf.WriteString("# KubeMG Dumb Agent\n")
	buf.WriteString("# Generated by the KubeMG bastion. Contains this cluster's registration\n")
	buf.WriteString("# token: treat it like a credential.\n")

	for _, name := range fileOrder(files) {
		if name == "kustomization.yaml" {
			continue
		}
		buf.WriteString("---\n")
		buf.WriteString(strings.TrimRight(files[name], "\n"))
		buf.WriteString("\n")
	}
	return buf.String(), nil
}

// Archive renders the package as a gzipped tarball rooted at PackageDir, ready
// to extract and hand to `kubectl apply -k`.
func Archive(opts Options) ([]byte, error) {
	files, err := Render(opts)
	if err != nil {
		return nil, err
	}

	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)

	for _, name := range fileOrder(files) {
		body := []byte(files[name])
		header := &tar.Header{
			Name: path.Join(PackageDir, name),
			Mode: 0o600,
			Size: int64(len(body)),
		}
		if err := tw.WriteHeader(header); err != nil {
			return nil, fmt.Errorf("write archive header for %s: %w", name, err)
		}
		if _, err := tw.Write(body); err != nil {
			return nil, fmt.Errorf("write archive entry for %s: %w", name, err)
		}
	}

	if err := tw.Close(); err != nil {
		return nil, fmt.Errorf("close tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("close gzip: %w", err)
	}
	return buf.Bytes(), nil
}

// fileOrder puts the known files in apply order and appends anything else
// alphabetically, so adding a manifest to base/ cannot silently drop it.
func fileOrder(files map[string]string) []string {
	out := make([]string, 0, len(files))
	seen := map[string]bool{}
	for _, name := range applyOrder {
		if _, ok := files[name]; ok {
			out = append(out, name)
			seen[name] = true
		}
	}

	rest := []string{}
	for name := range files {
		if !seen[name] {
			rest = append(rest, name)
		}
	}
	sort.Strings(rest)
	return append(out, rest...)
}

// imagePullSecrets renders the pod's pull secret list as a YAML flow sequence.
// No secret is an empty list rather than an absent key, so the manifest has one
// shape either way and a GitOps copy of the base has one placeholder to fill.
func imagePullSecrets(name string) string {
	if name == "" {
		return "[]"
	}
	return `[{name: ` + quote(name) + `}]`
}

// quote renders a value as a double-quoted YAML scalar.
func quote(value string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value)
	return `"` + escaped + `"`
}

// secretChecksum fingerprints what the agent Secret carries, for an annotation
// on the Deployment's pod template.
//
// The agent reads its Secret as environment variables, which Kubernetes fixes
// when the container starts. Without this, re-applying a package whose Secret
// changed — a rotated registration token above all, but also a moved public
// URL or a new pinned CA — updated the Secret and left the running pod
// presenting the old values forever, refused at every reconnect. A pod
// template that changes with the Secret is what makes the re-apply restart it.
// It is a truncated SHA-256 of a 256-bit secret: it identifies a generation
// and reveals nothing about the token.
func secretChecksum(opts Options) string {
	sum := sha256.Sum256([]byte(opts.BastionURL + "\n" + opts.ClusterToken + "\n" + opts.BastionCA))
	return hex.EncodeToString(sum[:8])
}
