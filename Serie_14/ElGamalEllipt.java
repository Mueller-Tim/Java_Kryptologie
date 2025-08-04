package kryptotrainer;

import mybiginteger.*;

import java.util.Objects;


public class ElGamalEllipt {


	  BigInteger p;   //Primzahl für GF(p)

	  BigInteger a,b;  //Parameter für die elliptische Kurve (y^2 = x^3 + ax + b)

	  BigInteger[] P = {BigInteger.ZERO, BigInteger.ZERO};  //ausgewählter Punkt (x,y) der elliptischen Kurve

	  BigInteger kA, kB; //geheimer Schlüssel von Alice resp. von Bob

	  BigInteger[] A =  {BigInteger.ZERO, BigInteger.ZERO};  //oeffentlicher Schluessel von Alice


	  /************************************************************************
	   ************************************************************************
	   * Methoden, die ausprogrammiert werden müssen.
	   ************************************************************************
	   ************************************************************************/


	    /**
	     * Berechnet die Verschlüsselung fuer eine Nachricht M, die als Punkt auf der elliptischen Kurve gegeben ist.
	     * @throws Exception
	     */

	    public BigInteger[] elliptEncrypt(BigInteger[] M) throws Exception
	    {

			BigInteger k = new BigInteger(p.bitLength(), new java.util.Random()).mod(p);


			BigInteger[] B = P[0].elliptMultiply(P[1], k, p, a, b);


			BigInteger[] kA_Mult = A[0].elliptMultiply(A[1], k, p, a, b);


			BigInteger[] C = elliptAdd2(M[0], M[1], kA_Mult[0], kA_Mult[1], p, a, b);


			return new BigInteger[]{B[0], B[1], C[0], C[1]};
	    }


	    /**
	     * Berechnet die Entschlüsselung für die Nachricht (B,C) mithilfe von k_A.
	     * @throws Exception
	     */

	    public BigInteger[] elliptDecrypt(BigInteger[] B, BigInteger[] C) throws Exception

	    {
			BigInteger[] kAB = B[0].elliptMultiply(B[1], kA, p, a, b);


			BigInteger[] kAB_neg = {kAB[0], kAB[1].negate().mod(p)};
			BigInteger[] M = elliptAdd2(C[0], C[1], kAB_neg[0], kAB_neg[1], p, a, b);

			return M;
	    }


	    /**
	     * Bestimmt zuerst eine Repräsentation der gegebenen Nachricht m als Punkt auf der elliptischen Kurve und berechnet dann die zugehörige Verschlüsselung
	     * @throws Exception
	     */


	    public BigInteger[] messageEncrypt(BigInteger m) throws Exception
	    {
			BigInteger x = m.mod(p);
			BigInteger y = null;

			while (y == null) {
				BigInteger rhs = x.pow(3).add(a.multiply(x)).add(b).mod(p);
				if (rhs.modPow(p.subtract(BigInteger.ONE).divide(BigInteger.valueOf(2)), p).equals(BigInteger.ONE)) {
					y = rhs.modPow(p.add(BigInteger.ONE).divide(BigInteger.valueOf(4)), p);
				} else {
					x = x.add(BigInteger.ONE).mod(p);
				}
			}

			BigInteger[] M = {x, y};
			return elliptEncrypt(M);
	    }


	    /**
	     * Bestimmt den durch das Chiffrat (B,C) verschlüsselten Punkt auf der Kurve und berechnet daraus die (durch eine Zahl repräsentierte) versendete Nachricht.
	     * @throws Exception
	     */



	    public BigInteger messageDecrypt(BigInteger[] B, BigInteger[] C) throws Exception
	    {
	    	BigInteger[] result = elliptDecrypt(B, C);


	    	return result[0];

	    }

	public BigInteger[] elliptAdd2(BigInteger P_x,
								   BigInteger P_y,
								   BigInteger Q_x,
								   BigInteger Q_y,
								   BigInteger p,
								   BigInteger a,
								   BigInteger b) throws Exception {

		BigInteger m;
		BigInteger x3;
		BigInteger y3;


		if (Objects.equals(P_x, Q_x) && Objects.equals(P_y, Q_y.negate().mod(p))) {
			return new BigInteger[]{p, BigInteger.valueOf(42)};
		}


		if (Objects.equals(P_x, Q_x) && Objects.equals(P_y, Q_y) && !Objects.equals(P_y, BigInteger.ZERO)) {
			m = (BigInteger.valueOf(3).multiply(P_x.pow(2)).add(a))
					.multiply(BigInteger.valueOf(2).multiply(P_y).modInverse(p)).mod(p);
			x3 = m.modPow(BigInteger.valueOf(2), p).subtract(BigInteger.valueOf(2).multiply(P_x)).mod(p);
			y3 = m.multiply(P_x.subtract(x3)).subtract(P_y).mod(p);
			return new BigInteger[]{x3.mod(p), y3.mod(p)};
		}


		if (!Objects.equals(P_x, Q_x)) {
			m = (Q_y.subtract(P_y)).multiply(Q_x.subtract(P_x).modInverse(p)).mod(p);
			x3 = m.modPow(BigInteger.valueOf(2), p).subtract(P_x).subtract(Q_x).mod(p);
			y3 = m.multiply(P_x.subtract(x3)).subtract(P_y).mod(p);
			return new BigInteger[]{x3.mod(p), y3.mod(p)};
		}


		return new BigInteger[]{P_x.mod(p), P_y.mod(p)};
	}



	  /************************************************************************
	   ************************************************************************
	   * Methoden, die fertig vorgegeben sind.
	   ************************************************************************
	   ************************************************************************/

	  public ElGamalEllipt() {
	  }

	  public void setPrimeNumber(BigInteger prime) {
	    p = prime;
	  }

	  public void setParam_a(BigInteger param_a)
	  {
		  a = param_a;
	  }

	  public void setParam_b(BigInteger param_b)
	  {
		  b = param_b;
	  }

	  public void setP(BigInteger[] point)
	  {
		  P[0] = point[0];
		  P[1] = point[1];
	  }

	  public void setKeyAlice(BigInteger keyAlice) throws Exception
	  {
		  kA = keyAlice;
		  A = P[0].elliptMultiply(P[1], kA, p, a, b);
	  }

	  public void setKeyBob(BigInteger keyBob)
	  {
		  kB = keyBob;
	  }

	}

