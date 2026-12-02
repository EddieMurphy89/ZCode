import type { LookupAddress } from "node:dns";
import { lookup } from "node:dns/promises";
import ipaddr from "ipaddr.js";
import { DEFAULT_WEBFETCH_TIMEOUT_MS } from "./webfetch-constants.js";
import { webFetchError } from "./webfetch-errors.js";

const IPV4_BENCHMARK_NETWORK = ipaddr.parseCIDR("198.18.0.0/15") as [ipaddr.IPv4, number];
const SPECIAL_USE_IPV6_NETWORKS: Array<[ipaddr.IPv6, number]> = [
  ipaddr.parseCIDR("64:ff9b:1::/48") as [ipaddr.IPv6, number],
  ipaddr.parseCIDR("100::/64") as [ipaddr.IPv6, number],
  ipaddr.parseCIDR("2001:2::/48") as [ipaddr.IPv6, number],
  ipaddr.parseCIDR("2001:10::/28") as [ipaddr.IPv6, number],
  ipaddr.parseCIDR("2001:20::/28") as [ipaddr.IPv6, number],
];
const DNS64_WELL_KNOWN_PREFIX = [0x00, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0];

export async function assertWebFetchEgress(url: URL): Promise<void> {
  const hostname = normalizeHostname(url.hostname);

  if (isLocalHostname(hostname)) {
    throw webFetchError("EgressBlocked", "WebFetch cannot access private or local hostnames", {
      hostname,
      url: url.toString(),
    });
  }

  if (isIpLiteral(hostname)) {
    assertPublicIpAddress(hostname, { hostname, url });
    return;
  }

  // 域名文本不决定出网边界，解析结果才决定：每个真实 GET（含每一次同主机重定向）之前
  // 都按当前 URL 重新解析，任一 A/AAAA 记录落在本地/私网/链路本地范围即阻断；解析失败、
  // 无记录或解析超时同样阻断。
  const addresses = await resolveEgressAddresses(hostname, url);
  for (const address of addresses) {
    if (isPublicIpAddress(address)) continue;
    // WebFetch 的错误会进入模型上下文，不能把域名解析出的内网地址当作探测结果回显。
    throw webFetchError("EgressBlocked", "WebFetch cannot access private or local addresses", {
      hostname,
      url: url.toString(),
    });
  }
}

function assertPublicIpAddress(address: string, context: { hostname: string; url: URL }): void {
  if (isPublicIpAddress(address)) return;

  throw webFetchError("EgressBlocked", "WebFetch cannot access private or local IP addresses", {
    address,
    hostname: context.hostname,
    url: context.url.toString(),
  });
}

async function resolveEgressAddresses(hostname: string, url: URL): Promise<string[]> {
  const addresses = await lookupAddresses(hostname, url);
  if (addresses.length === 0) {
    throw unresolvableHostnameError(hostname, url);
  }
  return addresses.map((entry) => entry.address);
}

// 解析预检与它守护的请求共用同一时间预算：不用 1s 这类短超时误伤慢网络下的公网 URL，
// 也不会在解析器无响应时让工具调用无限挂起。超时按阻断处理。
function lookupAddresses(hostname: string, url: URL): Promise<LookupAddress[]> {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(unresolvableHostnameError(hostname, url));
    }, DEFAULT_WEBFETCH_TIMEOUT_MS);
    lookup(hostname, { all: true, verbatim: true }).then(
      (addresses) => {
        clearTimeout(timer);
        resolve(addresses);
      },
      (error: unknown) => {
        clearTimeout(timer);
        reject(unresolvableHostnameError(hostname, url, error));
      },
    );
  });
}

function unresolvableHostnameError(hostname: string, url: URL, cause?: unknown): Error {
  return webFetchError(
    "EgressBlocked",
    `WebFetch cannot resolve a public address for ${hostname}`,
    { hostname, url: url.toString() },
    cause,
  );
}

function isPublicIpAddress(address: string): boolean {
  const parsed = parseIpAddress(address);
  if (!parsed) return false;

  const effectiveAddress = unwrapIpv6CarrierAddress(parsed) ?? parsed;
  if (isIpv4Address(effectiveAddress)) return isPublicIpv4(effectiveAddress);
  if (isIpv6Address(effectiveAddress)) return isPublicIpv6(effectiveAddress);
  return false;
}

function normalizeHostname(hostname: string): string {
  const trimmed = hostname.trim().toLowerCase();
  const withoutBrackets =
    trimmed.startsWith("[") && trimmed.endsWith("]") ? trimmed.slice(1, -1) : trimmed;
  return withoutBrackets.endsWith(".") ? withoutBrackets.slice(0, -1) : withoutBrackets;
}

export function isWebFetchIpLiteral(hostname: string): boolean {
  return isIpLiteral(normalizeHostname(hostname));
}

function isIpLiteral(hostname: string): boolean {
  return ipaddr.isValid(hostname);
}

function isLocalHostname(hostname: string): boolean {
  return hostname === "localhost" || hostname.endsWith(".localhost");
}

function parseIpAddress(address: string): ipaddr.IPv4 | ipaddr.IPv6 | undefined {
  try {
    return ipaddr.parse(normalizeHostname(address));
  } catch {
    return undefined;
  }
}

function unwrapIpv6CarrierAddress(address: ipaddr.IPv4 | ipaddr.IPv6): ipaddr.IPv4 | undefined {
  if (!isIpv6Address(address)) return undefined;
  if (address.isIPv4MappedAddress()) return address.toIPv4Address();

  // NAT64/DNS64 的 well-known prefix 会把 IPv4 私网地址编码成 IPv6；
  // 必须先还原低 32 位 IPv4 再套用同一套 public egress policy。
  const bytes = address.toByteArray();
  if (bytes.length !== 16) return undefined;
  if (!DNS64_WELL_KNOWN_PREFIX.every((byte, index) => bytes[index] === byte)) return undefined;
  return ipaddr.fromByteArray(bytes.slice(12)) as ipaddr.IPv4;
}

function isPublicIpv4(address: ipaddr.IPv4): boolean {
  if (address.match(IPV4_BENCHMARK_NETWORK)) return false;
  return address.range() === "unicast";
}

function isPublicIpv6(address: ipaddr.IPv6): boolean {
  // ipaddr.js 会把部分 special-use IPv6 前缀归类为 unicast；
  // WebFetch 的 public egress 边界需要显式排除这些非普通公网目标的地址段。
  if (SPECIAL_USE_IPV6_NETWORKS.some((network) => address.match(network))) return false;
  return address.range() === "unicast";
}

function isIpv4Address(address: ipaddr.IPv4 | ipaddr.IPv6): address is ipaddr.IPv4 {
  return address.kind() === "ipv4";
}

function isIpv6Address(address: ipaddr.IPv4 | ipaddr.IPv6): address is ipaddr.IPv6 {
  return address.kind() === "ipv6";
}
