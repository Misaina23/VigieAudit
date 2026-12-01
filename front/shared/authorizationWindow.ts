const DATE_ONLY = /^\d{4}-\d{2}-\d{2}$/;

function isCalendarDate(value: string): boolean {
  if (!DATE_ONLY.test(value)) return false;
  const parsed = new Date(`${value}T00:00:00.000Z`);
  return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

export function validateAuthorizationWindow(startDate: string, endDate: string): string | undefined {
  if (!isCalendarDate(startDate) || !isCalendarDate(endDate)) {
    return 'Renseignez des dates de validité réelles au format AAAA-MM-JJ.';
  }
  if (endDate < startDate) {
    return 'La date de fin doit être égale ou postérieure à la date de début.';
  }
  return undefined;
}

export function isAuthorizationWindowActive(
  startDate: string | undefined,
  endDate: string | undefined,
  now = new Date(),
): boolean {
  if (!startDate || !endDate || validateAuthorizationWindow(startDate, endDate)) return false;
  const todayUtc = now.toISOString().slice(0, 10);
  return startDate <= todayUtc && todayUtc <= endDate;
}

export function isAuthorizationWindowExpired(endDate: string | undefined, now = new Date()): boolean {
  if (!endDate || !isCalendarDate(endDate)) return true;
  return endDate < now.toISOString().slice(0, 10);
}

export function isAuthorizationWindowUpcoming(
  startDate: string | undefined,
  now = new Date(),
): boolean {
  if (!startDate || !isCalendarDate(startDate)) return false;
  return startDate > now.toISOString().slice(0, 10);
}
