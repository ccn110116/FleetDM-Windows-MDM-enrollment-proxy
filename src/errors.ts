export type SoapFaultSubcode =
  | "s:MessageFormat"
  | "s:Authentication"
  | "s:Authorization"
  | "s:EnrollmentServer"
  | "a:InvalidSecurity";

export class BadRequestError extends Error {
  readonly subcode: SoapFaultSubcode;
  readonly publicMessage: string;

  constructor(
    internalMessage: string,
    publicMessage = "Malformed or unsupported SOAP request",
    subcode: SoapFaultSubcode = "s:MessageFormat",
  ) {
    super(internalMessage);
    this.name = "BadRequestError";
    this.publicMessage = publicMessage;
    this.subcode = subcode;
  }
}

export class AuthError extends Error {
  readonly subcode: SoapFaultSubcode;
  readonly publicMessage: string;

  constructor(
    internalMessage: string,
    publicMessage = "Authentication failed",
    subcode: SoapFaultSubcode = "s:Authentication",
  ) {
    super(internalMessage);
    this.name = "AuthError";
    this.publicMessage = publicMessage;
    this.subcode = subcode;
  }
}

export class PayloadTooLargeError extends Error {
  constructor(maxBytes: number) {
    super(`Request body exceeds ${maxBytes} byte limit`);
    this.name = "PayloadTooLargeError";
  }
}

export class UpstreamError extends Error {
  readonly publicMessage: string;

  constructor(
    internalMessage: string,
    publicMessage = "Upstream enrollment service error",
  ) {
    super(internalMessage);
    this.name = "UpstreamError";
    this.publicMessage = publicMessage;
  }
}
