// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { StrictMode } from "react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import BootstrapPage from "@/app/bootstrap/page";
import type { BootstrapStartResponse } from "@/lib/types";
import { fromBase64Url, toBase64Url } from "@/lib/webauthn";

const SUB = "018f3c1e-6f0a-7d7e-9a53-1f2e3d4c5b6a";
const TOKEN = "dGhpcy1pcy1hLWZha2UtdG9rZW4tZm9yLXRlc3Rpbmc";
const CRED = "EBESExQVFhcYGRobHB0eHw";
const CHALLENGE = "Zm9vYmFyYmF6cXV4Zm9vYmFyYmF6cXV4Zm9vYmFyYmE";
const START: BootstrapStartResponse = {
  challenge_id: "018f3c20-1a2b-7c3d-8e4f-5a6b7c8d9e0f",
  options: {
    publicKey: {
      rp: { name: "rustsso", id: "console.test" },
      user: { id: "AY88Hm8KfX6aUx8uPUxbag", name: SUB, displayName: "rustsso operator" },
      challenge: CHALLENGE,
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      extensions: { credProps: true, uvm: true },
    },
  },
};
const CREDENTIAL = { id: CRED, rawId: CRED, type: "public-key", response: { attestationObject: "o2Nm", clientDataJSON: "e30", transports: ["internal"] }, clientExtensionResults: { credProps: { rk: true } } };

class FakeCredential {
  id = CRED;
  type = "public-key";
  rawId = fromBase64Url(CRED).buffer;
  response = { attestationObject: new Uint8Array([163, 99, 102]).buffer, clientDataJSON: new Uint8Array([123, 125]).buffer, getTransports: () => ["internal"] };
  getClientExtensionResults = () => ({ credProps: { rk: true } });
}

type Reply = () => Response | Promise<Response>;
const calls: { url: string; init: RequestInit; body: unknown }[] = [];
const create = vi.fn<(options: CredentialCreationOptions) => Promise<unknown>>();
const stored = vi.fn();
const start = vi.fn<Reply>();
const finish = vi.fn<Reply>();

const fail = (status: number, error: string): Reply => () => Response.json({ error }, { status });
const token = () => screen.getByLabelText<HTMLInputElement>("Bootstrap token");
const label = () => screen.getByLabelText<HTMLInputElement>("Passkey label (optional)");
const button = () => screen.getByRole<HTMLButtonElement>("button", { name: "Enroll passkey" });
const type = (input: HTMLInputElement, value: string) => fireEvent.change(input, { target: { value } });
const paths = () => calls.map((c) => c.url);
/** The token is in no attribute and nowhere in the serialized page. */
const expectUnserialized = () => {
  const input = screen.queryByLabelText<HTMLInputElement>("Bootstrap token");
  if (input) expect([input.getAttribute("value"), input.hasAttribute("name")]).toEqual([null, false]);
  expect(document.documentElement.outerHTML).not.toContain(TOKEN);
};
const deferred = () => {
  let answer!: (response: Response) => void;
  const promise = new Promise<Response>((resolve) => (answer = resolve));
  return { promise, answer };
};
const attempt = (value = TOKEN) => {
  type(token(), value);
  fireEvent.click(button());
};

beforeEach(() => {
  calls.length = 0;
  create.mockReset().mockImplementation(async () => new FakeCredential());
  start.mockReset().mockImplementation(() => Response.json(START));
  finish.mockReset().mockImplementation(() => Response.json({ credential_id: CRED, label: null }));
  stored.mockReset();
  vi.stubGlobal("PublicKeyCredential", FakeCredential);
  vi.stubGlobal("navigator", { credentials: { create } });
  vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
    calls.push({ url, init, body: JSON.parse(String(init.body)) });
    return url.endsWith("/start") ? start() : finish();
  });
  vi.spyOn(Storage.prototype, "setItem").mockImplementation(stored);
});
afterEach(() => {
  expectUnserialized();
  cleanup();
  expect(stored).not.toHaveBeenCalled(); // no path may write to localStorage or sessionStorage
  expect([localStorage.length, sessionStorage.length]).toEqual([0, 0]);
});

it("explains where the token comes from, and masks it until asked", () => {
  render(<BootstrapPage />);
  const help = document.getElementById(token().getAttribute("aria-describedby")!)!;
  expect(help.textContent).toMatch(/rustsso bootstrap-admin.*one-time token.*expires in 10 minutes/);
  expect([token().type, token().name, token().getAttribute("spellcheck")]).toEqual(["password", "", "false"]); // no name: nothing to put in a URL
  fireEvent.click(screen.getByRole("button", { name: "Show token" }));
  expect(token().type).toBe("text");
  fireEvent.click(screen.getByRole("button", { name: "Hide token" }));
  expect(token().type).toBe("password");
  expect(screen.getByRole("link", { name: "Sign in" }).getAttribute("href")).toBe("/login");

  expect(button().disabled).toBe(true);
  type(token(), " \u0085 ");
  expect(button().disabled).toBe(true);
  type(token(), TOKEN);
  expect(button().disabled).toBe(false);
});

it("enrolls: start → navigator.credentials.create → finish → confirmation, and drops the token", async () => {
  finish.mockImplementation(() => Response.json({ credential_id: CRED, label: "First key" }));
  const view = render(<StrictMode><BootstrapPage /></StrictMode>);
  type(label(), "\u0085 First key ");
  fireEvent.click(screen.getByRole("button", { name: "Show token" }));
  attempt(` ${TOKEN}\n`);
  expect(token().disabled).toBe(true);

  const heading = await screen.findByRole("heading", { name: "First operator enrolled" });
  expect(document.activeElement).toBe(heading);
  expect(calls.map(({ url, init, body }) => [init.method, url, body])).toEqual([
    ["POST", "/api/admin/bootstrap/start", { token: TOKEN }],
    ["POST", "/api/admin/bootstrap/finish", { token: TOKEN, challenge_id: START.challenge_id, credential: CREDENTIAL, label: "First key" }],
  ]);
  for (const { init } of calls) expect(new Headers(init.headers).has("x-csrf-token")).toBe(false);
  const { publicKey } = create.mock.calls[0]![0];
  expect(toBase64Url((publicKey!.challenge as Uint8Array<ArrayBuffer>).buffer)).toBe(CHALLENGE);
  expect(publicKey).toMatchObject({ rp: { id: "console.test" }, user: { name: SUB }, authenticatorSelection: { userVerification: "required" } });

  expect(screen.getByText(SUB)).toBeTruthy();
  expect(screen.getByText("First key")).toBeTruthy();
  expect(screen.getByText(CRED)).toBeTruthy();
  expect(screen.getByRole("status").textContent).toContain("not signed in yet");
  expect(screen.getByRole("link", { name: "Sign in with the new passkey" }).getAttribute("href")).toBe("/login");
  expect(screen.queryByLabelText("Bootstrap token")).toBeNull();
  expect(view.container.innerHTML).not.toContain(TOKEN);
});

it("never serializes the token: while typing, toggling, in flight, or after success", async () => {
  const [starting, finishing] = [deferred(), deferred()];
  start.mockReturnValue(starting.promise);
  finish.mockReturnValue(finishing.promise);
  render(<BootstrapPage />);
  expect(token().autocomplete).toBe("off");
  for (const length of [1, 20, TOKEN.length]) {
    type(token(), TOKEN.slice(0, length));
    expect([token().value, token().getAttribute("value")]).toEqual([TOKEN.slice(0, length), null]);
  }
  expectUnserialized();
  for (const [name, shown] of [["Show token", "text"], ["Hide token", "password"], ["Show token", "text"]] as const) {
    fireEvent.click(screen.getByRole("button", { name }));
    expect([token().type, token().value]).toEqual([shown, TOKEN]); // toggling keeps what was typed
    expectUnserialized();
  }

  const input = token();
  fireEvent.click(button());
  expect([input.value, input.type, input.disabled]).toEqual(["", "password", true]); // emptied by the submit itself
  await waitFor(() => expect(paths()).toEqual(["/api/admin/bootstrap/start"]));
  expectUnserialized();

  starting.answer(Response.json(START));
  await waitFor(() => expect(paths()).toHaveLength(2));
  expect([token(), token().value, token().disabled]).toEqual([input, "", true]);
  expectUnserialized();

  finishing.answer(Response.json({ credential_id: CRED, label: null }));
  await screen.findByRole("heading", { name: "First operator enrolled" });
  expect(calls.map((c) => (c.body as { token: string }).token)).toEqual([TOKEN, TOKEN]);
  expect(input.value).toBe("");
  expectUnserialized();
});

it("empties the field when the page is left before a submit", async () => {
  const { unmount } = render(<BootstrapPage />);
  const input = token();
  type(input, TOKEN);
  unmount();
  await waitFor(() => expect(input.value).toBe(""));
  expect([input.getAttribute("value"), input.outerHTML.includes(TOKEN)]).toEqual([null, false]);
  expectUnserialized();
});

it("leaves a blank label out of the request", async () => {
  render(<BootstrapPage />);
  type(label(), " \u0085 ");
  attempt();
  expect(await screen.findByText(/Unnamed passkey/)).toBeTruthy();
  expect(calls[1]!.body).toEqual({ token: TOKEN, challenge_id: START.challenge_id, credential: CREDENTIAL });
});

it("asks for no passkey with a label the server would refuse", async () => {
  render(<BootstrapPage />);
  for (const [value, valid] of [["", true], ["😀".repeat(64), true], ["😀".repeat(65), false], ["a\tb", false], [`\u0085${"n".repeat(64)}`, true], [`\uFEFF${"n".repeat(64)}`, false]] as const) {
    type(label(), value);
    expect(label().checkValidity(), JSON.stringify(value)).toBe(valid);
  }
  attempt();
  expect(calls).toHaveLength(0);
});

it.each([
  [401, "invalid_bootstrap_token", /invalid, expired or already used.*bootstrap-admin/],
  [400, "invalid_request", /rejected the request as malformed/],
  [403, "origin_mismatch", /Open it at its configured address/],
  [404, "not_found", /not available on this server/],
  [409, "conflict", /can no longer be used.*bootstrap-admin/],
  [410, "gone", /can no longer be used.*bootstrap-admin/],
  [503, "unavailable", /service is unavailable \(503\)/],
])("explains %d %s of start, asks for no passkey and clears the token", async (status, code, message) => {
  start.mockImplementation(fail(status, code));
  render(<BootstrapPage />);
  fireEvent.click(screen.getByRole("button", { name: "Show token" }));
  attempt();
  expect((await screen.findByRole("alert")).textContent).toMatch(message);
  expect([token().value, token().type, document.body.innerHTML.includes(TOKEN)]).toEqual(["", "password", false]);
  expectUnserialized();
  expect(create).not.toHaveBeenCalled();
  expect(paths()).toEqual(["/api/admin/bootstrap/start"]);
});

it.each([
  [401, "invalid_bootstrap_token", /invalid, expired or already used/],
  [400, "registration_rejected", /did not accept this passkey, and the token is now used up.*bootstrap-admin/],
  [404, "subject_not_found", /token is now used up/],
  [409, "credential_already_registered", /token is now used up/],
  [410, "gone", /token is now used up/],
  [504, "upstream_timeout", /did not confirm the enrollment\. Try to sign in/],
])("explains %d %s of finish and clears the token", async (status, code, message) => {
  finish.mockImplementation(fail(status, code));
  render(<BootstrapPage />);
  attempt();
  expect((await screen.findByRole("alert")).textContent).toMatch(message);
  expect([token().value, button().disabled]).toEqual(["", true]);
  expectUnserialized();
  expect(screen.queryByRole("heading", { name: "First operator enrolled" })).toBeNull();
});

it("treats a lost answer to finish as unknown, not as a failure", async () => {
  finish.mockRejectedValue(new TypeError("fetch failed"));
  render(<BootstrapPage />);
  attempt();
  expect((await screen.findByRole("alert")).textContent).toMatch(/did not confirm the enrollment/);
});

it("clears the token after a dismissed prompt, and takes the same one again", async () => {
  create.mockRejectedValueOnce(new DOMException("dismissed", "NotAllowedError"));
  render(<BootstrapPage />);
  type(label(), "First key");
  attempt();
  expect((await screen.findByRole("alert")).textContent).toMatch(/dismissed or timed out.*not used up/);
  expect([token().value, label().value]).toEqual(["", "First key"]);
  expect(paths()).toEqual(["/api/admin/bootstrap/start"]);

  attempt();
  expect(await screen.findByRole("heading", { name: "First operator enrolled" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("closes the prompt when the page is left, and never sends finish", async () => {
  let signal: AbortSignal | undefined;
  let answer: (credential: unknown) => void = () => {};
  create.mockImplementation((options) => {
    signal = options.signal!;
    return new Promise((resolve) => (answer = resolve));
  });
  const { unmount } = render(<BootstrapPage />);
  attempt();
  await waitFor(() => expect(create).toHaveBeenCalled());
  expect(signal!.aborted).toBe(false);
  unmount();
  expect(signal!.aborted).toBe(true);
  answer(new FakeCredential()); // even an authenticator that answers late
  await new Promise((resolve) => setTimeout(resolve));
  expect(paths()).toEqual(["/api/admin/bootstrap/start"]);
  expect(document.body.innerHTML).not.toContain(TOKEN);
});

it("reports a browser without passkeys and disables enrollment", () => {
  vi.stubGlobal("PublicKeyCredential", undefined);
  render(<BootstrapPage />);
  type(token(), TOKEN);
  expect(screen.getByRole("alert").textContent).toContain("does not support passkeys");
  expect(button().disabled).toBe(true);
});
