export const SEV_ORDER = ["Critical", "High", "Medium", "Low", "Info"];

export const sevKey = (s) => { const v = (s || "info").toLowerCase(); return v.charAt(0).toUpperCase() + v.slice(1); };
