/** Shared auth/domain types mirroring the backend auth serializers. */

/** The two roles the backend assigns (R3.1). */
export type Role = "user" | "admin";

/** Digital-identity attributes embedded into certificates (R4.3). */
export interface DigitalIdentity {
  common_name: string | null;
  organization: string | null;
  country: string | null;
}

/** Safe public view of a user account (matches backend `UserRead`, R4.1). */
export interface User {
  id: number;
  email: string;
  name: string;
  role: Role;
  identity: DigitalIdentity;
}

/** Response body of `POST /auth/login`. */
export interface TokenResponse {
  access_token: string;
  token_type: string;
  user: User;
}

/** Response body of `POST /auth/register`. */
export interface RegisterResponse {
  user: User;
}
