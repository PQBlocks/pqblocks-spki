# Integration patterns

## Certificate inventory

Extract the subject's SPKI through the existing X.509 decoder. Count the returned profile and role separately from the issuer signature. Keep unknown and excluded identifiers in distinct buckets. Track decoder and profile errors separately so incomplete input cannot look like a classical key.

## Migration reporting

Compare two snapshots using the explicit OID and configured asset identity. Reissuing a certificate with a new issuer algorithm can leave the subject's key unchanged. Record both changes independently. Use the application's trust engine before making any acceptance decision.

## Provisioning diagnostics

During enrollment, flag unexpected parameters or a wrong key length before handing the original bytes to the configured provider. Validate key contents with that provider. A successful structural check alone is insufficient to enroll a device.
