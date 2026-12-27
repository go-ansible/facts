package facts

import (
	"reflect"
	"runtime"
	"testing"
)

func TestLinuxVirtualFacts(t *testing.T) {
	cases := []struct {
		name string
		raw  map[string]string
		want map[string]any
	}{
		{
			name: "bare metal",
			raw:  map[string]string{"system": "Linux"},
			want: map[string]any{
				"virtualization_type":       "NA",
				"virtualization_role":       "NA",
				"virtualization_tech_guest": []any{},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "docker cgroup",
			raw:  map[string]string{"system": "Linux", "virt_cg_docker": "1"},
			want: map[string]any{
				"virtualization_type":       "docker",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"container", "docker"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "containerd cgroup",
			raw:  map[string]string{"system": "Linux", "virt_cg_containerd": "1"},
			want: map[string]any{
				"virtualization_type":       "containerd",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"container", "containerd"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "podman environ",
			raw:  map[string]string{"system": "Linux", "virt_env_podman": "1", "virt_env_container": "1"},
			want: map[string]any{
				"virtualization_type":       "podman",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"container", "podman"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "systemd container",
			raw:  map[string]string{"system": "Linux", "virt_systemd_container": "lxc"},
			want: map[string]any{
				"virtualization_type":       "lxc",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"container", "lxc"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "openvz guest",
			raw:  map[string]string{"system": "Linux", "virt_openvz": "1"},
			want: map[string]any{
				"virtualization_type":       "openvz",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"container", "openvz"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "openvz host",
			raw:  map[string]string{"system": "Linux", "virt_openvz": "1", "virt_openvz_host": "1"},
			want: map[string]any{
				"virtualization_type":       "openvz",
				"virtualization_role":       "host",
				"virtualization_tech_guest": []any{},
				"virtualization_tech_host":  []any{"openvz"},
			},
		},
		{
			name: "xen host",
			raw:  map[string]string{"system": "Linux", "virt_xen": "1", "virt_xen_host": "1"},
			want: map[string]any{
				"virtualization_type":       "xen",
				"virtualization_role":       "host",
				"virtualization_tech_guest": []any{},
				"virtualization_tech_host":  []any{"xen"},
			},
		},
		{
			name: "DMI kvm",
			raw:  map[string]string{"system": "Linux", "virt_product_name": "KVM"},
			want: map[string]any{
				"virtualization_type":       "kvm",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"kvm"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "DMI vmware",
			raw:  map[string]string{"system": "Linux", "virt_product_name": "VMware Virtual Platform"},
			want: map[string]any{
				"virtualization_type":       "VMware",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"VMware"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "DMI virtualbox",
			raw:  map[string]string{"system": "Linux", "virt_bios_vendor": "innotek GmbH"},
			want: map[string]any{
				"virtualization_type":       "virtualbox",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"virtualbox"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "kvm and vbox modules",
			raw: map[string]string{
				"system": "Linux", "virt_mod_kvm": "1", "virt_mod_vboxdrv": "1", "virt_dev_kvm": "1",
			},
			want: map[string]any{
				"virtualization_type":       "kvm",
				"virtualization_role":       "host",
				"virtualization_tech_guest": []any{},
				"virtualization_tech_host":  []any{"kvm", "virtualbox"},
			},
		},
		{
			name: "virtio guest",
			raw:  map[string]string{"system": "Linux", "virt_mod_virtio": "1"},
			want: map[string]any{
				"virtualization_type":       "kvm",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{},
				// Real adds kvm to host_tech in this branch too.
				"virtualization_tech_host": []any{"kvm"},
			},
		},
		{
			name: "container wins over DMI but DMI tech still recorded",
			raw: map[string]string{
				"system": "Linux", "virt_cg_docker": "1", "virt_product_name": "KVM",
			},
			want: map[string]any{
				"virtualization_type":       "docker",
				"virtualization_role":       "guest",
				"virtualization_tech_guest": []any{"container", "docker", "kvm"},
				"virtualization_tech_host":  []any{},
			},
		},
		{
			name: "VxID host",
			raw:  map[string]string{"system": "Linux", "virt_vxid": "0"},
			want: map[string]any{
				"virtualization_type":       "linux_vserver",
				"virtualization_role":       "host",
				"virtualization_tech_guest": []any{},
				"virtualization_tech_host":  []any{"linux_vserver"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := linuxVirtualFacts(tc.raw)
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %#v\nwant %#v", got, tc.want)
			}
		})
	}
}

func TestAssembleUsesLinuxVirtualFactsOnlyOnLinux(t *testing.T) {
	linux := assemble(map[string]string{
		"system": "Linux", "distribution": "Ubuntu",
		"virt_product_name": "KVM",
	}, "", nil)
	if linux["virtualization_type"] != "kvm" || linux["virtualization_role"] != "guest" {
		t.Errorf("Linux virtualization = %v/%v, want kvm/guest", linux["virtualization_type"], linux["virtualization_role"])
	}
	darwin := assemble(map[string]string{
		"system": "Darwin", "distribution": "MacOSX",
	}, "", nil)
	if darwin["virtualization_type"] != "" || darwin["virtualization_role"] != "" {
		t.Errorf("Darwin virtualization = %v/%v, want generic empties", darwin["virtualization_type"], darwin["virtualization_role"])
	}
}

func TestProbeReportsLinuxVirtualizationSignals(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("Linux-only probe section")
	}
	raw := runProbeHere(t)
	for _, key := range []string{
		"virt_cg_docker", "virt_env_container", "virt_product_name", "virt_sys_vendor",
		"virt_bios_vendor", "virt_cpu_qemu", "virt_vxid", "virt_mod_kvm",
		"virt_mod_vboxdrv", "virt_mod_virtio", "virt_dev_kvm", "virt_dmidecode_product",
	} {
		if _, ok := raw[key]; !ok {
			t.Errorf("probe did not report %s", key)
		}
	}
	for _, key := range []string{"virt_cg_docker", "virt_env_container", "virt_mod_kvm", "virt_dev_kvm"} {
		if v := raw[key]; v != "0" && v != "1" {
			t.Errorf("%s = %q, want 0 or 1", key, v)
		}
	}
	out := assemble(raw, "", nil)
	if out["virtualization_type"] == "" || out["virtualization_type"] == nil {
		t.Errorf("virtualization_type = %#v, want a value", out["virtualization_type"])
	}
	if _, ok := out["virtualization_tech_guest"].([]any); !ok {
		t.Errorf("virtualization_tech_guest = %#v, want list", out["virtualization_tech_guest"])
	}
	if _, ok := out["virtualization_tech_host"].([]any); !ok {
		t.Errorf("virtualization_tech_host = %#v, want list", out["virtualization_tech_host"])
	}
}
