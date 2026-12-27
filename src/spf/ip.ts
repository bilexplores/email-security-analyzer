/** IPv4 and IPv6 parsing and CIDR matching, without dependencies. */

export function parseIpv4(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    const octet = Number(part);
    if (octet > 255) return null;
    value = value * 256 + octet;
  }
  return value >>> 0;
}

export function ipv4InCidr(ip: string, network: string, cidr: number): boolean {
  const ipValue = parseIpv4(ip);
  const netValue = parseIpv4(network);
  if (ipValue === null || netValue === null) return false;
  if (cidr < 0 || cidr > 32) return false;
  if (cidr === 0) return true;
  const mask = cidr === 32 ? 0xffffffff : (0xffffffff << (32 - cidr)) >>> 0;
  return (ipValue & mask) === (netValue & mask);
}

/** Expand an IPv6 address to eight 16-bit groups, or null when it is not valid. */
export function parseIpv6(ip: string): number[] | null {
  let text = ip.trim().toLowerCase();
  if (text.startsWith('[') && text.endsWith(']')) text = text.slice(1, -1);
  if (text.includes('%')) text = text.split('%')[0];

  // Embedded IPv4 tail (e.g. ::ffff:192.0.2.1).
  if (text.includes('.')) {
    const lastColon = text.lastIndexOf(':');
    if (lastColon === -1) return null;
    const v4 = parseIpv4(text.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = (v4 >>> 16).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    text = `${text.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = text.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] === '' ? [] : halves[0].split(':');
  const tail = halves.length === 2 && halves[1] !== '' ? halves[1].split(':') : [];
  if (halves.length === 2 && halves[1] === '') {
    // "1::" has an empty tail, handled below.
  }
  const groups: number[] = [];
  for (const group of head) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    groups.push(parseInt(group, 16));
  }
  const tailGroups: number[] = [];
  for (const group of tail) {
    if (!/^[0-9a-f]{1,4}$/.test(group)) return null;
    tailGroups.push(parseInt(group, 16));
  }
  if (halves.length === 2) {
    const missing = 8 - groups.length - tailGroups.length;
    if (missing < 0) return null;
    return [...groups, ...new Array<number>(missing).fill(0), ...tailGroups];
  }
  if (groups.length !== 8) return null;
  return groups;
}

export function ipv6InCidr(ip: string, network: string, cidr: number): boolean {
  const ipGroups = parseIpv6(ip);
  const netGroups = parseIpv6(network);
  if (!ipGroups || !netGroups) return false;
  if (cidr < 0 || cidr > 128) return false;
  let remaining = cidr;
  for (let i = 0; i < 8; i++) {
    if (remaining <= 0) return true;
    const bits = Math.min(16, remaining);
    const mask = bits === 16 ? 0xffff : (0xffff << (16 - bits)) & 0xffff;
    if ((ipGroups[i] & mask) !== (netGroups[i] & mask)) return false;
    remaining -= bits;
  }
  return true;
}

export function isIpv4(ip: string): boolean {
  return parseIpv4(ip) !== null;
}

export function isIpv6(ip: string): boolean {
  return !isIpv4(ip) && parseIpv6(ip) !== null;
}

/** Does the address fall inside the given network? Handles both families. */
export function ipInNetwork(ip: string, network: string, cidr4?: number, cidr6?: number): boolean {
  if (isIpv4(ip) && isIpv4(network)) return ipv4InCidr(ip, network, cidr4 ?? 32);
  if (isIpv6(ip) && isIpv6(network)) return ipv6InCidr(ip, network, cidr6 ?? 128);
  return false;
}
