/** Pretty-print JSON tool output; leave plain text alone. */
export function formatText(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

export function summarize(text: string, max = 140): string {
  const flat = text.replace(/\s+/g, " ").trim();
  return flat.length > max ? `${flat.slice(0, max - 1)}…` : flat;
}

/** Finds a consent link in a gateway message, if the gateway asks the user to grant access. */
export function consentUrl(text: string): string | undefined {
  if (!/interaction_required/i.test(text)) return undefined;
  return /https?:\/\/[^\s"'<>)]+/.exec(text)?.[0];
}
