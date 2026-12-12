# Prueba de integración contra PyJWT real

Demuestra clpip corriendo contra una librería real, no contra un verificador de
juguete. Compara una versión vulnerable y una parcheada de PyJWT usando el mismo
verificador descuidado (`verifier_sloppy.py`): acepta RS256 y HS256 con la misma
clave y no comprueba `exp` ni `aud`.

## Montarla

```bash
python3 -m venv /tmp/vuln_env
/tmp/vuln_env/bin/pip install "pyjwt==2.12.1" "cryptography>=42"
# genera /tmp/jwtdemo_*.pem y /tmp/jwtdemo_sample.txt con setup_keys.py
python3 examples/integration/setup_keys.py
```

## Correr

```bash
# contra PyJWT 2.12.1 (vulnerable)
clpip run --sample @/tmp/jwtdemo_sample.txt --pubkey /tmp/jwtdemo_pub.pem \
  --privkey /tmp/jwtdemo_priv.pem \
  -- /tmp/vuln_env/bin/python examples/integration/verifier_sloppy.py

# contra la versión del sistema (parcheada)
clpip run --sample @/tmp/jwtdemo_sample.txt --pubkey /tmp/jwtdemo_pub.pem \
  --privkey /tmp/jwtdemo_priv.pem \
  -- python3 examples/integration/verifier_sloppy.py
```

## Qué enseña (resultado honesto)

- **Confusión de algoritmo por PEM/DER**: PyJWT 2.12.1 la **rechaza** gracias a
  su guard anti-confusión (CVE-2022-29217). Por ese camino la librería está
  endurecida. El CVE-2026-48526 se dispara por el camino de `PyJWK`/`PyJWKClient`
  (claves en formato JWK), que es otra configuración del verificador y no la que
  prueba este ejemplo.
- **Validación de claims**: el verificador descuidado acepta tokens expirados,
  sin `exp` y con `aud`/`iss` equivocados — en **ambas** versiones de PyJWT.
  clpip lo detecta y falla el build. Aquí es donde ocurren la mayoría de los
  incidentes reales: no en romper la cripto, sino en configurar mal la librería.

Conclusión: el valor de clpip no es romper una librería, sino detectar cómo la
configuras mal. Las variantes DER y de mutación de la batería `alg_confusion`
sí atrapan a verificadores hechos a mano que no llevan guard.
