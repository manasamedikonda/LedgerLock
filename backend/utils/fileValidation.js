/**
 * Validate actual file magic bytes against the declared MIME type.
 * Prevents extension/MIME spoofing (e.g. renaming an executable to .pdf or .png).
 */
function validateFileSignature(buffer, mimetype) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    return false;
  }

  switch (mimetype) {
    case 'application/pdf':
      return buffer.subarray(0, 5).toString('ascii') === '%PDF-';

    case 'image/png':
      return (
        buffer.length >= 8 &&
        buffer[0] === 0x89 &&
        buffer[1] === 0x50 &&
        buffer[2] === 0x4e &&
        buffer[3] === 0x47 &&
        buffer[4] === 0x0d &&
        buffer[5] === 0x0a &&
        buffer[6] === 0x1a &&
        buffer[7] === 0x0a
      );

    case 'image/jpeg':
      return buffer.length >= 3 && buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff;

    case 'image/webp':
      return (
        buffer.length >= 12 &&
        buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
        buffer.subarray(8, 12).toString('ascii') === 'WEBP'
      );

    case 'application/vnd.openxmlformats-officedocument.wordprocessingml.document':
      return buffer.length >= 4 && buffer[0] === 0x50 && buffer[1] === 0x4b && buffer[2] === 0x03 && buffer[3] === 0x04;

    case 'application/msword':
      return (
        buffer.length >= 4 &&
        buffer[0] === 0xd0 &&
        buffer[1] === 0xcf &&
        buffer[2] === 0x11 &&
        buffer[3] === 0xe0
      );

    case 'text/plain':
      // Reject binary payloads masquerading as plain text
      return !buffer.includes(0x00);

    default:
      return false;
  }
}

module.exports = { validateFileSignature };
