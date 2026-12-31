export async function api(path, body) {
  const res = await fetch("/api/v1/identity/" + path, {
    method: body ? "POST" : "GET",
    headers: { "Content-Type": "application/json", "X-AQIL": "1" },
    body: JSON.stringify(body),
    cache: "no-store",
  });
  if (!res.ok) {
    const msg = {
      400: "Check the account settings.",
      401: "Credentials invalid or expired. Check your code and try again.",
      403: "Access denied by policy.",
      409: "Username or email already exists.",
      422: "Check the format of your entries.",
      429: "Too many attempts. Wait five minutes.",
      503: "Identity service unavailable.",
    };
    const err = new Error(msg[res.status] || "Request failed.");
    err.status = res.status;
    throw err;
  }
  return res.json();
}
export function Field({ label, ...props }) {
  return (
    <label>
      {label}
      <input required {...props} />
    </label>
  );
}
