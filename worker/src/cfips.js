// Cloudflare's published IPv4 ranges (https://www.cloudflare.com/ips-v4) – workers cannot open raw sockets to these.
const CF_V4 = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18', '108.162.192.0/18',
  '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
  '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22'];
const ip2n = (ip) => ip.split('.').reduce((a, x) => a * 256 + +x, 0);
export function isCloudflareIp(ip) {
  if (ip.includes(':')) return /^(2400:cb00|2606:4700|2803:f800|2405:b500|2405:8100|2a06:98c0|2a06:98c1|2c0f:f248):/i.test(ip);
  const n = ip2n(ip);
  return CF_V4.some((c) => { const [b, l] = c.split('/'); const size = 2 ** (32 - +l); const s = ip2n(b); return n >= s && n < s + size; });
}
