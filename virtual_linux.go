package facts

import (
	"sort"
	"strconv"
	"strings"
)

// linuxVirtualFacts mirrors Ansible's LinuxVirtual collector
// (ansible/module_utils/facts/virtual/linux.py): the probe collects the
// same host signals real reads (cgroup/container markers, DMI, Xen,
// /proc/modules, /proc/cpuinfo, VxID, /dev/kvm, dmidecode) and this maps
// them in real's own priority order. A host matching nothing reports
// "NA"/"NA" with empty tech lists, as real does on bare metal.
func linuxVirtualFacts(raw map[string]string) map[string]any {
	guest := map[string]bool{}
	host := map[string]bool{}
	addGuest := func(s string) { guest[s] = true }
	addHost := func(s string) { host[s] = true }
	truthy := func(key string) bool { return raw[key] == "1" }

	found := false
	vtype, role := "", ""
	setTypeRole := func(t, r string) {
		if !found {
			vtype, role = t, r
			found = true
		}
	}

	// Containers: /proc/1/cgroup markers (real checks each line in this
	// order: docker, lxc, containerd).
	if truthy("virt_cg_docker") {
		addGuest("docker")
		setTypeRole("docker", "guest")
	}
	if truthy("virt_cg_lxc") {
		addGuest("lxc")
		setTypeRole("lxc", "guest")
	}
	if truthy("virt_cg_containerd") {
		addGuest("containerd")
		setTypeRole("containerd", "guest")
	}

	// /proc/1/environ container= markers.
	if truthy("virt_env_lxc") {
		addGuest("lxc")
		setTypeRole("lxc", "guest")
	}
	if truthy("virt_env_podman") {
		addGuest("podman")
		setTypeRole("podman", "guest")
	}
	if truthy("virt_env_container") {
		addGuest("container")
		setTypeRole("container", "guest")
	}

	// OpenVZ: real assigns the type unconditionally here, and only sets
	// the role if nothing earlier already decided it.
	if truthy("virt_openvz") {
		vtype = "openvz"
		if truthy("virt_openvz_host") {
			addHost("openvz")
			if !found {
				role = "host"
			}
		} else {
			addGuest("openvz")
			if !found {
				role = "guest"
			}
		}
		found = true
	}

	systemdContainer := raw["virt_systemd_container"]
	if systemdContainer != "" {
		addGuest(systemdContainer)
		setTypeRole(systemdContainer, "guest")
	}

	if truthy("virt_dockerenv") {
		addGuest("docker")
		setTypeRole("docker", "guest")
	}

	for _, tech := range []string{"docker", "lxc", "podman", "openvz", "containerd"} {
		if guest[tech] {
			addGuest("container")
			break
		}
	}
	if systemdContainer != "" {
		addGuest("container")
	}

	if truthy("virt_xen") {
		if truthy("virt_xen_host") {
			addHost("xen")
			setTypeRole("xen", "host")
		} else {
			setTypeRole("xen", "guest")
		}
		found = true
	}

	// Real assumes guest before checking DMI, and removes the role
	// again if DMI finds nothing.
	if !found {
		role = "guest"
	}
	productName := raw["virt_product_name"]
	sysVendor := raw["virt_sys_vendor"]
	productFamily := raw["virt_product_family"]
	biosVendor := raw["virt_bios_vendor"]
	dmiSet := func(t string) {
		if !found {
			vtype = t
			found = true
		}
	}
	switch {
	case isOneOf(productName, "KVM", "KVM Server", "Bochs", "AHV", "CloudStack KVM Hypervisor"):
		addGuest("kvm")
		dmiSet("kvm")
	}
	if sysVendor == "oVirt" {
		addGuest("oVirt")
		dmiSet("oVirt")
	}
	if sysVendor == "Red Hat" {
		if productFamily == "RHV" {
			addGuest("RHV")
			dmiSet("RHV")
		} else if productName == "RHEV Hypervisor" {
			addGuest("RHEV")
			dmiSet("RHEV")
		}
	}
	if strings.HasPrefix(productName, "VMware") {
		addGuest("VMware")
		dmiSet("VMware")
	}
	if isOneOf(productName, "OpenStack Compute", "OpenStack Nova") {
		addGuest("openstack")
		dmiSet("openstack")
	}
	if productName == "BHYVE" {
		addGuest("bhyve")
		dmiSet("bhyve")
	}
	if biosVendor == "Xen" {
		addGuest("xen")
		dmiSet("xen")
	}
	if biosVendor == "innotek GmbH" {
		addGuest("virtualbox")
		dmiSet("virtualbox")
	}
	if isOneOf(biosVendor, "Amazon EC2", "DigitalOcean", "Hetzner", "Linode") {
		addGuest("kvm")
		dmiSet("kvm")
	}
	if isOneOf(sysVendor, "QEMU", "Amazon EC2", "DigitalOcean", "Google", "Scaleway", "Nutanix") {
		addGuest("kvm")
		dmiSet("kvm")
	}
	if sysVendor == "KubeVirt" {
		addGuest("KubeVirt")
		dmiSet("KubeVirt")
	}
	if sysVendor == "Microsoft Corporation" {
		addGuest("VirtualPC")
		dmiSet("VirtualPC")
	}
	if sysVendor == "Parallels Software International Inc." {
		addGuest("parallels")
		dmiSet("parallels")
	}
	if sysVendor == "OpenStack Foundation" {
		addGuest("openstack")
		dmiSet("openstack")
	}

	if !found {
		role = ""
	}

	if vxid := raw["virt_vxid"]; vxid != "" {
		if n, err := strconv.Atoi(vxid); err == nil {
			if !found {
				vtype = "linux_vserver"
			}
			if n == 0 {
				addHost("linux_vserver")
				if !found {
					role = "host"
				}
			} else {
				addGuest("linux_vserver")
				if !found {
					role = "guest"
				}
			}
			found = true
		}
	}

	// /proc/cpuinfo signatures, in real's if/elif order.
	cpuMatches := []struct {
		key  string
		tech string
		kind string
	}{
		{"virt_cpu_qemu", "kvm", "kvm"},
		{"virt_cpu_uml_vendor", "uml", "uml"},
		{"virt_cpu_uml_model", "uml", "uml"},
		{"virt_cpu_pseries", "kvm", "kvm"},
		{"virt_cpu_powervm", "powervm_lx86", "powervm_lx86"},
	}
	for _, m := range cpuMatches {
		if !truthy(m.key) {
			continue
		}
		addGuest(m.tech)
		if !found {
			vtype = m.kind
			role = "guest"
			found = true
		}
	}
	if truthy("virt_cpu_ibm_s390") {
		addGuest("PR/SM")
		if !found {
			vtype = "PR/SM"
		}
		if truthy("virt_lscpu_present") && raw["virt_lscpu_hypervisor"] != "" {
			tech := raw["virt_lscpu_hypervisor"]
			addGuest(tech)
			if !found {
				vtype = tech
			}
		} else if !truthy("virt_lscpu_present") {
			addGuest("ibm_systemz")
			if !found {
				vtype = "ibm_systemz"
			}
		}
		if !found {
			if vtype == "PR/SM" {
				role = "LPAR"
			} else {
				role = "guest"
			}
			found = true
		}
	}

	// /proc/modules: kvm, vboxdrv, virtio.
	if truthy("virt_mod_kvm") {
		addHost("kvm")
		if !found {
			vtype, role = "kvm", "host"
		}
		if truthy("virt_rhev_vdsm") {
			addHost("RHEV")
			if !found {
				vtype = "RHEV"
			}
		}
		found = true
	}
	if truthy("virt_mod_vboxdrv") {
		addHost("virtualbox")
		if !found {
			vtype, role, found = "virtualbox", "host", true
		}
	}
	if truthy("virt_mod_virtio") {
		// Real adds kvm to host_tech even in the guest/virtio branch.
		addHost("kvm")
		if !found {
			vtype, role, found = "kvm", "guest", true
		}
	}

	if product := raw["virt_dmidecode_product"]; product != "" {
		var parts []string
		for _, line := range strings.Split(product, "\n") {
			if strings.HasPrefix(line, "#") {
				continue
			}
			parts = append(parts, strings.TrimSpace(line))
		}
		vendorName := strings.Join(parts, "")
		if strings.HasPrefix(vendorName, "VMware") {
			addGuest("VMware")
			setTypeRole("VMware", "guest")
		}
		if strings.Contains(product, "BHYVE") {
			addGuest("bhyve")
			setTypeRole("bhyve", "guest")
		}
	}

	if truthy("virt_dev_kvm") {
		addHost("kvm")
		setTypeRole("kvm", "host")
	}

	if !found {
		vtype, role = "NA", "NA"
	}
	return map[string]any{
		"virtualization_type":       vtype,
		"virtualization_role":       role,
		"virtualization_tech_guest": techList(guest),
		"virtualization_tech_host":  techList(host),
	}
}

func isOneOf(s string, vals ...string) bool {
	for _, v := range vals {
		if s == v {
			return true
		}
	}
	return false
}

func techList(m map[string]bool) []any {
	out := make([]any, 0, len(m))
	names := make([]string, 0, len(m))
	for name := range m {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		out = append(out, name)
	}
	return out
}
