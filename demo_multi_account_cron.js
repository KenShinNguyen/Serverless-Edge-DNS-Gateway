async function cloudflareRequest(api, token, options = {}) {
    const response = await fetch(api, {
        ...options,
        headers: { Authorization: `Bearer ${token}`, "Content-Type": "application/json" }
    });
    const data = await response.json();
    if (!response.ok || data.success !== true) {
        const codes = (data.errors || []).map(error => error.code).join(", ");
        throw new Error(`Cloudflare DNS API failed (HTTP ${response.status}, codes: ${codes})`);
    }
    return data.result;
}

export default {
    async fetch() {
        return new Response("Cron Worker is running.", { status: 200 });
    },

    async scheduled(_event, env) {
        const { CF_API_TOKEN, CF_ZONE_ID, CF_RECORD_ID, CNAME_TARGETS } = env;
        if (!CF_API_TOKEN || !CF_ZONE_ID || !CF_RECORD_ID || !CNAME_TARGETS) {
            throw new Error("Configure CF_API_TOKEN, CF_ZONE_ID, CF_RECORD_ID and CNAME_TARGETS");
        }
        const targets = CNAME_TARGETS.toLowerCase().split(/[\s,]+/).filter(Boolean);
        const hostname = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
        if (!targets.length || targets.some(target => target.length > 253 || !hostname.test(target))) {
            throw new Error("CNAME_TARGETS must contain valid hostnames");
        }

        const api = `https://api.cloudflare.com/client/v4/zones/${CF_ZONE_ID}/dns_records/${CF_RECORD_ID}`;
        const current = await cloudflareRequest(api, CF_API_TOKEN);
        if (current?.type !== "CNAME") throw new Error("The selected DNS record must be a CNAME");
        const next = targets[(targets.indexOf(current.content.toLowerCase()) + 1) % targets.length];
        if (current.content.toLowerCase() === next) return;

        const updated = await cloudflareRequest(api, CF_API_TOKEN, {
            method: "PATCH",
            body: JSON.stringify({ content: next })
        });
        if (updated?.content?.toLowerCase() !== next) throw new Error("Unexpected CNAME after update");
        console.log(`Thành công! ${current.content} → ${next}`);
    }
};
