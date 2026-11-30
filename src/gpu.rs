//! GPU information via `nvidia-smi` (ships with the NVIDIA driver).

use tokio::process::Command;

/// A command that never opens a console window when smxd runs hidden.
pub fn quiet_command(program: &str) -> Command {
    #[allow(unused_mut)]
    let mut c = Command::new(program);
    #[cfg(windows)]
    c.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    c
}

async fn query(fields: &str) -> Option<String> {
    let out = quiet_command("nvidia-smi")
        .args([&format!("--query-gpu={fields}"), "--format=csv,noheader,nounits"])
        .output()
        .await
        .ok()?;
    out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

pub async fn names() -> Vec<String> {
    query("name,memory.total")
        .await
        .map(|s| {
            s.lines()
                .filter_map(|l| {
                    let (name, mem) = l.rsplit_once(',')?;
                    Some(format!("{} ({} MiB)", name.trim(), mem.trim()))
                })
                .collect()
        })
        .unwrap_or_default()
}

pub struct Stats {
    pub util: u32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub temp_c: u32,
}

/// Stats of the first GPU.
pub async fn stats() -> Option<Stats> {
    let s = query("utilization.gpu,memory.used,memory.total,temperature.gpu").await?;
    // Newer drivers print some fields as decimals (e.g. temperature "38.50").
    let v: Vec<f64> = s.lines().next()?.split(',').map(|x| x.trim().parse::<f64>().ok()).collect::<Option<_>>()?;
    Some(Stats {
        util: *v.first()? as u32,
        mem_used_mb: *v.get(1)? as u64,
        mem_total_mb: *v.get(2)? as u64,
        temp_c: v.get(3)?.round() as u32,
    })
}
