use std::fs;
use std::path::Path;

use aya::maps::PerCpuArray;
use aya::programs::{tc, SchedClassifier, TcAttachType};
use aya::util::nr_cpus;
use aya::{Ebpf, EbpfLoader};
use ua2f_common::{PacketConfig, Stats, UaTemplate, MAX_UA_TEMPLATE_LEN};

pub struct EbpfFastPath {
    bpf: Ebpf,
    iface: String,
    attach_type: TcAttachType,
}

impl EbpfFastPath {
    pub fn load_and_attach(
        obj_path: &Path,
        iface: &str,
        direction: &str,
        ua_template: &[u8],
        mut pkt_cfg: PacketConfig,
    ) -> Result<Self, String> {
        let bytes = fs::read(obj_path)
            .map_err(|e| format!("failed to read eBPF object {}: {e}", obj_path.display()))?;
        let mut loader = EbpfLoader::new();
        loader.btf(None);
        let mut bpf = loader
            .load(&bytes)
            .map_err(|e| format!("failed to load eBPF ELF into kernel: {e}"))?;
        drop(loader);
        drop(bytes);
        #[cfg(target_env = "gnu")]
        unsafe {
            libc::malloc_trim(0);
        }

        // Populate per-CPU UA replacement template map before attaching TC hook.
        let mut tpl = UaTemplate::default_f();
        if !ua_template.is_empty() {
            tpl.mode = 1;
            tpl.len = ua_template.len().min(MAX_UA_TEMPLATE_LEN) as u32;
            for i in 0..MAX_UA_TEMPLATE_LEN {
                tpl.buf[i] = if i < ua_template.len() {
                    ua_template[i]
                } else {
                    b' '
                };
            }
        }

        let ncpus = nr_cpus().map_err(|(_, e)| format!("nr_cpus failed: {e}"))?;
        let per_cpu_tpl = aya::maps::PerCpuValues::try_from(vec![tpl; ncpus])
            .map_err(|e| format!("PerCpuValues init failed: {e}"))?;
        let mut tpl_map: PerCpuArray<_, UaTemplate> = bpf
            .map_mut("UA_TEMPLATE")
            .ok_or_else(|| "UA_TEMPLATE map not found in eBPF object".to_string())?
            .try_into()
            .map_err(|e| format!("UA_TEMPLATE map cast failed: {e}"))?;
        tpl_map
            .set(0, per_cpu_tpl, 0)
            .map_err(|e| format!("UA_TEMPLATE map set failed: {e}"))?;

        pkt_cfg.is_ingress = if direction == "egress" { 0 } else { 1 };
        if let Some(m) = bpf.map_mut("PKT_CONFIG") {
            let per_cpu_cfg = aya::maps::PerCpuValues::try_from(vec![pkt_cfg; ncpus])
                .map_err(|e| format!("PKT_CONFIG PerCpuValues init failed: {e}"))?;
            let mut cfg_map: PerCpuArray<_, PacketConfig> = m
                .try_into()
                .map_err(|e| format!("PKT_CONFIG map cast failed: {e}"))?;
            cfg_map
                .set(0, per_cpu_cfg, 0)
                .map_err(|e| format!("PKT_CONFIG map set failed: {e}"))?;
        }

        // Ensure clsact qdisc exists on target interface (ignore EEXIST).
        let _ = tc::qdisc_add_clsact(iface);

        let attach_type = match direction {
            "egress" => TcAttachType::Egress,
            _ => TcAttachType::Ingress,
        };

        let prog: &mut SchedClassifier = bpf
            .program_mut("ua2f_tc_fastpath")
            .ok_or_else(|| "program ua2f_tc_fastpath not found".to_string())?
            .try_into()
            .map_err(|e| format!("program cast to SchedClassifier failed: {e}"))?;
        prog.load()
            .map_err(|e| format!("eBPF verifier rejected ua2f_tc_fastpath: {e}"))?;
        prog.attach(iface, attach_type)
            .map_err(|e| format!("failed to attach TC {direction} on {iface}: {e}"))?;

        Ok(Self {
            bpf,
            iface: iface.to_string(),
            attach_type,
        })
    }

    pub fn read_stats(&self) -> Stats {
        let mut total = Stats::default();
        if let Some(map) = self.bpf.map("STATS") {
            if let Ok(arr) = PerCpuArray::<_, Stats>::try_from(map) {
                if let Ok(vals) = arr.get(&0, 0) {
                    for s in vals.iter() {
                        total.packets_seen += s.packets_seen;
                        total.ua_rewritten += s.ua_rewritten;
                        total.fallback_to_nfq += s.fallback_to_nfq;
                        total.non_http += s.non_http;
                        total.http_keepalive += s.http_keepalive;
                        total.http_close_offload += s.http_close_offload;
                    }
                }
            }
        }
        total
    }

    pub fn iface(&self) -> &str {
        &self.iface
    }

    pub fn attach_label(&self) -> &'static str {
        match self.attach_type {
            TcAttachType::Egress => "egress",
            TcAttachType::Ingress => "ingress",
            _ => "tc",
        }
    }
}
