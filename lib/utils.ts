import sodium from 'libsodium-wrappers-sumo';

export { cn } from 'cn';

export function after(ms: number, work: () => void): Promise<void> {
  return new Promise((resolve, reject) => {
    setTimeout(() => {
      try {
        work();
        resolve();
      } catch (error) {
        reject(error);
      }
    }, ms);
  });
}

export const generateAsymmetricKeys = async () => {
  await sodium.ready;

  const keyPair = sodium.crypto_kx_keypair();
  let keys = {
    publicKey: sodium.to_base64(keyPair.publicKey),
    privateKey: sodium.to_base64(keyPair.privateKey),
  };

  return keys;
};

export const computePublicKey = async (privateKey: string) => {
  await sodium.ready;

  let key = sodium.crypto_scalarmult_base(sodium.from_base64(privateKey));
  return sodium.to_base64(key);
};

export function startFileDownload(
  data: any,
  filename: string,
  mime?: string,
  bom: any = undefined,
) {
  const blobData = typeof bom !== 'undefined' ? [bom, data] : [data];
  const blob = new Blob(blobData, { type: mime || 'application/octet-stream' });

  const blobURL =
    window.URL && window.URL.createObjectURL
      ? window.URL.createObjectURL(blob)
      : window.webkitURL.createObjectURL(blob);
  const tempLink = document.createElement('a');
  tempLink.style.display = 'none';
  tempLink.href = blobURL;
  tempLink.setAttribute('download', filename);

  if (typeof tempLink.download === 'undefined') {
    tempLink.setAttribute('target', '_blank');
  }

  document.body.appendChild(tempLink);
  tempLink.click();

  setTimeout(function () {
    document.body.removeChild(tempLink);
    window.URL.revokeObjectURL(blobURL);
  }, 200);
}
