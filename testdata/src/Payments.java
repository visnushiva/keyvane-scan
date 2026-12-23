import java.security.*;
import javax.crypto.Cipher;

class Payments {
  void sign() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA");
    Signature s = Signature.getInstance("SHA256withECDSA");
    MessageDigest md = MessageDigest.getInstance("MD5");
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
  }
}
