import type { PasskeyRegisterStartResponse, RegistrationCredentialJson, SessionStart } from "./types";

export function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
}

export function toBase64Url(buffer: ArrayBuffer): string {
  const binary = String.fromCharCode(...new Uint8Array(buffer));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function toRequestOptions(json: SessionStart["options"]["publicKey"]): PublicKeyCredentialRequestOptions {
  return {
    ...json,
    // The console only ever accepts user-verified assertions.
    userVerification: "required",
    challenge: fromBase64Url(json.challenge),
    allowCredentials: json.allowCredentials?.map((c) => ({ ...c, id: fromBase64Url(c.id) })),
    // Kept as sent; the DOM types do not know every extension webauthn-rs asks for (`uvm`).
    extensions: json.extensions as AuthenticationExtensionsClientInputs | undefined,
  };
}

export function serializeAssertion(credential: PublicKeyCredential) {
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON),
      authenticatorData: toBase64Url(response.authenticatorData),
      signature: toBase64Url(response.signature),
      userHandle: response.userHandle ? toBase64Url(response.userHandle) : null,
    },
  };
}

export function toCreationOptions(json: PasskeyRegisterStartResponse["options"]["publicKey"]): PublicKeyCredentialCreationOptions {
  return {
    ...json,
    challenge: fromBase64Url(json.challenge),
    user: { ...json.user, id: fromBase64Url(json.user.id) },
    excludeCredentials: json.excludeCredentials?.map((c) => ({ ...c, id: fromBase64Url(c.id) })),
    extensions: json.extensions as AuthenticationExtensionsClientInputs | undefined,
  };
}

// The transports webauthn-rs can parse; it rejects the whole credential for any other name.
const TRANSPORTS = ["usb", "nfc", "ble", "internal", "hybrid"];

/** The JSON webauthn-rs reads as a `RegisterPublicKeyCredential`. */
export function serializeCreationCredential(credential: PublicKeyCredential): RegistrationCredentialJson {
  const response = credential.response as AuthenticatorAttestationResponse;
  // Absent on older browsers; the server then stores no transport hint.
  const transports = response.getTransports?.().filter((t) => TRANSPORTS.includes(t));
  const { credProps } = credential.getClientExtensionResults?.() ?? {};
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      attestationObject: toBase64Url(response.attestationObject),
      clientDataJSON: toBase64Url(response.clientDataJSON),
      ...(transports && { transports }),
    },
    // Only the JSON-safe result webauthn-rs asks for; other extension outputs can hold raw buffers.
    clientExtensionResults: credProps ? { credProps: { rk: credProps.rk } } : {},
  };
}
