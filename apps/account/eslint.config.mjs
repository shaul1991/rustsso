import next from "eslint-config-next/core-web-vitals";
import nextTs from "eslint-config-next/typescript";

const config = [
  ...next,
  ...nextTs,
  { ignores: [".next/**", "next-env.d.ts"] },
  {
    // Sign-in, sign-out, and 401 handling use full navigations on purpose: they
    // discard in-memory session state (CSRF token, router cache) at the auth boundary.
    rules: { "@next/next/no-location-assign-relative-destination": "off" },
  },
];

export default config;
