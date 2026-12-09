export function formatIST(iso?: string | null): string {
  if (!iso) return "-";
  const hasTz = /[zZ]$|[+-]\d{2}:?\d{2}$/.test(iso);
  const dt = new Date(hasTz ? iso : `${iso}Z`);
  if (Number.isNaN(dt.getTime())) {
    return iso.slice(0, 19).replace("T", " ");
  }
  const parts = new Intl.DateTimeFormat("en-US", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
    hour12: true,
  }).formatToParts(dt);
  const map: Record<string, string> = {};
  for (const p of parts) {
    map[p.type] = p.value;
  }
  const period = (map.dayPeriod || "").toUpperCase();
  return `${map.year}-${map.month}-${map.day} ${map.hour}:${map.minute}:${map.second} ${period} IST`;
}
