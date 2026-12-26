type Descriptor = { type: "public-key"; id: string; transports?: AuthenticatorTransport[] };
type Extensions = Record<string, unknown>;

/** `PublicKeyCredentialRequestOptions` as webauthn-rs serialises it: binary fields are base64url. */
export type RequestOptionsJson = Omit<PublicKeyCredentialRequestOptions, "challenge" | "allowCredentials" | "extensions"> & {
  challenge: string;
  allowCredentials?: Descriptor[];
  extensions?: Extensions;
};
export type CreationOptionsJson = Omit<PublicKeyCredentialCreationOptions, "challenge" | "user" | "excludeCredentials" | "extensions"> & {
  challenge: string;
  user: { id: string; name: string; displayName: string };
  excludeCredentials?: Descriptor[];
  extensions?: Extensions;
};

export function fromBase64Url(value: string): Uint8Array<ArrayBuffer> {
  const base64 = value.replace(/-/g, "+").replace(/_/g, "/");
  return Uint8Array.from(atob(base64), (c) => c.charCodeAt(0));
}

export function toBase64Url(buffer: ArrayBuffer): string {
  const binary = String.fromCharCode(...new Uint8Array(buffer));
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

const decodeIds = (list?: Descriptor[]) => list?.map((c) => ({ ...c, id: fromBase64Url(c.id) }));

export function toRequestOptions(json: RequestOptionsJson): PublicKeyCredentialRequestOptions {
  return {
    ...json,
    challenge: fromBase64Url(json.challenge),
    allowCredentials: decodeIds(json.allowCredentials),
    // Kept as sent; the DOM types do not know every extension webauthn-rs asks for (`uvm`).
    extensions: json.extensions as AuthenticationExtensionsClientInputs | undefined,
  };
}

export function toCreationOptions(json: CreationOptionsJson): PublicKeyCredentialCreationOptions {
  return {
    ...json,
    challenge: fromBase64Url(json.challenge),
    user: { ...json.user, id: fromBase64Url(json.user.id) },
    excludeCredentials: decodeIds(json.excludeCredentials),
    extensions: json.extensions as AuthenticationExtensionsClientInputs | undefined,
  };
}

function publicKey(credential: Credential | null): PublicKeyCredential {
  if (credential?.type !== "public-key") throw new DOMException("No passkey", "NotAllowedError");
  return credential as PublicKeyCredential;
}

/** Signs in: `navigator.credentials.get`, serialised for `/login/passkey/finish`. */
export async function getPasskey(options: RequestOptionsJson) {
  const credential = publicKey(await navigator.credentials.get({ publicKey: toRequestOptions(options) }));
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

/** Registers a passkey (sign-up and "Add passkey"): `navigator.credentials.create`, serialised for a `finish` route. */
export async function createPasskey(options: CreationOptionsJson) {
  const credential = publicKey(await navigator.credentials.create({ publicKey: toCreationOptions(options) }));
  const response = credential.response as AuthenticatorAttestationResponse;
  return {
    id: credential.id,
    rawId: toBase64Url(credential.rawId),
    type: credential.type,
    response: {
      clientDataJSON: toBase64Url(response.clientDataJSON),
      attestationObject: toBase64Url(response.attestationObject),
      transports: response.getTransports?.() ?? [],
    },
  };
}
