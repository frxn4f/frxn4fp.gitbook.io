---
description: >-
  Aviso: este post no es un writeup. No describe la resolución del laboratorio
  ni incluye pasos, comandos ni datos concretos del mismo. Es una experiencia
  personal, a nivel general, sobre el proceso
keywords:
  - challenge labs
  - medtech
  - oscp
  - active directory
  - training labs
  - pentesting
  - review
  - offsec
  - offensive security
icon: puzzle
---

# \[1] Medtech

#### Qué es MedTech

MedTech es el Challenge Lab #1 del PEN-200, el curso de OffSec que prepara para la certificación OSCP. El curso incluye varios entornos de laboratorio virtuales, cada uno pensado para que ganes práctica como profesional de la seguridad ofensiva. Los challenge labs son de los más exigentes: en lugar de una máquina aislada, te encuentras con un escenario más completo y tienes que avanzar por tu cuenta hasta el final. <a href="https://specterops.io/blog/2025/03/25/getting-the-most-value-out-of-the-oscp-the-pen-200-labs/" target="_blank">specterops</a>

***

Cuando empecé el Challenge Lab MedTech no me sentía preparado. Lo había abierto con ganas, pero en cuanto me enfrenté a un entorno de verdad me di cuenta de que me faltaba práctica. Así que decidí parar y ponerme a practicar en HackTheBox durante unos días o una semana, para coger algo de soltura antes de volver al lab.

Cuando volví, le dediqué 2 o 3 días. No sé cuántas horas le metí cada día, la verdad, pero casi todo el progreso llegó el último. Es curioso, porque durante bastante tiempo parecía que no me movía de sitio.

#### Dónde me atasqué

En el tunneling. Nunca lo había hecho, y eso fue un problema. Ya sabía que tenía que tunelizar, porque había visto que desde una máquina comprometida podía llegar a sitios que desde mi propio host no alcanzaba. El problema es que no tenía ni idea de cómo montarlo, así que fui probando cosas, unas que tenían sentido y otras que no, y ninguna terminaba de funcionar.

Al final acabé pidiendo ayuda en el Discord de OffSec. Me orientaron hacia una herramienta concreta, y en cuanto la probé todo encajó. Lo que más me sirvió no fue la respuesta en sí, sino entender por qué lo que había intentado antes no funcionaba.

#### Lo que más me gustó

Notar el cambio. Al poco de estar dando vueltas sin avanzar, empecé a moverme mucho mejor, y eso me hizo ver que el bloqueo del principio había sido parte del proceso y no una señal de que no servía para esto.

#### Lo que me llevo

* No te obsesiones con un solo objetivo. Yo insistí en entrar directamente a un host en vez de montar un túnel y enumerar desde dentro, y perdí tiempo por eso.
* Antes de culpar a algo, compruébalo. Pensé que un firewall me bloqueaba las conexiones, y no era eso.
* Prueba las herramientas antes de depender de ellas. Mi túnel no estaba bien configurado y me tocó repasarlo desde cero.
* Cuidado con los bloqueos. Probar variantes de una pista ambigua puede dejarte la cuenta bloqueada, así que mejor pensar dos veces antes de insistir.
* Los labs se reinician y cambian de IP. Si tus scripts y tus notas dependen de direcciones fijas, te vas a dar cuenta a las malas.
* Toma notas desde el principio, aunque te parezca que no hace falta. Cuando vuelves después de unos días, te salvan.

#### Lo que haría distinto

Un montón de cosas, la verdad. Pero no me arrepiento de cómo lo hice. Si hoy sé hacerlo mejor es precisamente porque lo aprendí en esta primera vez que lo resolví. Atascarse es parte del proceso, y de hecho creo que es la parte que más se aprende.

***

<div data-with-frame="true"><figure><img src="../../../../.gitbook/assets/{7CBE5C68-698B-4EAA-A326-3ABA906DCDBB}.png" alt=""><figcaption></figcaption></figure></div>
