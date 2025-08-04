package kryptotrainer;

import mybiginteger.*;

import java.util.Random;

/**
 * <p>Title: KryptoTrainer</p>
 * <p>Description: Übungsumgebung für das Wahlfach Kryptologie</p>
 * <p>Copyright: Copyright (c) 2006 / Samuel Beer</p>
 * <p>Company: Zürcher Hochschule Winterthur</p>
 * @author Samuel Beer
 * @version 1.0
 */

public class ElGamal {

  int bitLengthPublicKey;          // Länge der Primzahl p in Bits

  BigInteger[] publicKeyAlice;     // Öffentlicher Schlüssel (p,g,A) von Alice

  BigInteger privateKeyAlice;      // Privater Schlüssel a von Alice

  BigInteger plainText;            // Klartext Bob -> Alice

  BigInteger[] cipheredText;       // Chiffrat (B,c) Bob -> Alice

  BigInteger decipheredText;       // Dechiffrierter Text Bob -> Alice


  /************************************************************************
   ************************************************************************
   * Methoden, die ausprogrammiert werden müssen.
   ************************************************************************
   ************************************************************************/

  /**
   * Serie 8_Aufgabe 2
   *
   *  Eine sichere Primzahl p vereinfacht die Suche nach g, weil:
   *    - Die ORdnung der Gruppe Z^*_p ist 2q, hat also eine einfache Faktorisierung
   *    - folglich muss g als erzeugendes Element nur nicht die Ordnung 2 oder q haben
   *    - dadurch wird der Aufwand kleiner um zu Überprüfen ob g ein erzeugendes Element ist.
   *
   *
   * Öffentlichen Schlüssel (p,g,A) und privaten Schlüssel (a) für Alice
   * generieren und in publicKeyAlice bzw. privateKeyAlice speichern.
   */
  public void generateKeyPair() {
    BigInteger.createTableOfPrimes(300);

    Random rnd = new Random();
    BigInteger p = BigInteger.myProbableSafePrime(bitLengthPublicKey, 100, rnd);


    BigInteger q = p.subtract(BigInteger.ONE).divide(BigInteger.valueOf(2));
    BigInteger g;


    do{
      g = new BigInteger(bitLengthPublicKey, rnd).mod(p);
    } while (g.modPow(q, p).equals(BigInteger.ONE) || g.modPow(BigInteger.valueOf(2), p).equals(BigInteger.ONE));


    BigInteger a  = new BigInteger(bitLengthPublicKey-1, rnd).mod(p.subtract(BigInteger.valueOf(2))).add(BigInteger.valueOf(2));
    privateKeyAlice = a;

    BigInteger A = g.modPow(privateKeyAlice,p);

    publicKeyAlice = new BigInteger[] {p, g, A};

  }

  /**
   * Chiffrat (B,c) Bob -> Alice erstellen und in cipheredText abspeichern.
   */
  public void createCipheredText() {
    Random rnd = new Random();
    BigInteger p = publicKeyAlice[0];
    BigInteger g = publicKeyAlice[1];
    BigInteger A = publicKeyAlice[2];

    BigInteger b  = new BigInteger(bitLengthPublicKey-1, rnd).mod(p.subtract(BigInteger.valueOf(2))).add(BigInteger.valueOf(2));


    BigInteger B = g.modPow(b,p);

    BigInteger c = A.modPow(b,p).multiply(plainText).mod(p);

    cipheredText = new BigInteger[] {B,c};
  }

  /**
   * Dechiffrierten Text Bob -> Alice erstellen und in decipheredText abspeichern.
   */
  public void createDecipheredText() {

    BigInteger B = cipheredText[0];
    BigInteger c = cipheredText[1];
    BigInteger p = publicKeyAlice[0];

    BigInteger m = c.multiply(B.modPow(p.subtract(BigInteger.ONE).subtract(privateKeyAlice),p)).mod(p);

    decipheredText = m;
  }


  /************************************************************************
   ************************************************************************
   * Methoden, die fertig vorgegeben sind.
   ************************************************************************
   ************************************************************************/

  public ElGamal() {
  }

  public void setBitLength(int len) {
    bitLengthPublicKey = len;
  }

  public void setPlainText(BigInteger plain) {
    plainText = plain;
  }

  public BigInteger[] getCipheredText() {
    return cipheredText;
  }

  public BigInteger getDecipheredText() {
    return decipheredText;
  }

  public BigInteger[] getPublicKey() {
    return publicKeyAlice;
  }

  public BigInteger getPrivateKey() {
    return privateKeyAlice;
  }
}
