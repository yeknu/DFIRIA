# DFIRIA

Plataforma de agentes de IA para **respuesta a incidentes, threat hunting y análisis forense digital (DFIR)**.

DFIRIA es una adaptación de [ARTEX](https://github.com/BaaRai/ARTEX) —un framework de pentesting autónomo— reorientada a la **defensa**: en lugar de buscar y explotar vulnerabilidades, reconstruye lo ocurrido en un incidente, acota su alcance y propone contención, con un operador humano siempre al mando.

> ⚠️ **Estado: en desarrollo temprano.** Este repositorio contiene, por ahora, la documentación del proyecto y la primera funcionalidad propia (tablero de peticiones al operador) en forma de parche sobre ARTEX. El código base de ARTEX **no** se ha importado aún.

---

## Idea

Un portal donde el analista define el caso y los accesos (cuentas de Windows o Linux, Microsoft Sentinel, Defender u otro EDR), y un conjunto de agentes coordinados investiga sobre esa información: parten de una hipótesis, consultan donde tienen acceso y piden lo que les falta.

El diseño que se hereda de ARTEX:

- **Planificador + trabajadores:** un agente reparte intenciones y varios las ejecutan con herramientas reales.
- **Doble grafo:** separa la exploración de cada tarea de un grafo compartido de activos (aquí: equipos, cuentas e IoC del caso).
- **Puerta de aprobación:** toda acción que escriba requiere aprobación humana.
- **Almacén de secretos cifrado** y **sandbox por tarea** en contenedores desechables.

## Primera funcionalidad: tablero de peticiones al operador

Lo que una investigación necesita de la persona, en un solo sitio y respondido de forma asíncrona, **sin detener** a los agentes:

- **Accesos:** desde la primera descripción del incidente, el agente lista los accesos que hacen falta (sistema, privilegio mínimo, para qué), para que el operador los gestione con el cliente.
- **Preguntas de contexto:** las dudas que solo una persona puede resolver — _«¿Se reinició el servidor X a propósito a las 03:10?»_, _«¿A quién pertenece la cuenta Y y qué rol tiene?»_.
- Cada respuesta vuelve a los agentes como indicación del operador en la siguiente ronda.

Implementación en [`patches/dfiria-01-peticiones-al-operador.patch`](patches/).

## Hoja de ruta

- [x] Tablero de peticiones al operador (accesos + preguntas de contexto)
- [ ] Prompts DFIR de los agentes y validación del objetivo
- [ ] Intermediario de credenciales (inyectarlas sin exponerlas al modelo)
- [ ] Conectores: Microsoft Sentinel y Defender (KQL), Entra, primer EDR
- [ ] Imagen de análisis: Hayabusa, Chainsaw, Plaso, Volatility, YARA, Sigma
- [ ] Línea temporal, hash de evidencias y cadena de custodia
- [ ] Interfaz en español

## Uso previsto

DFIRIA es una herramienta **defensiva**, para usar únicamente sobre sistemas **propios o cuando se cuenta con autorización explícita** del titular (un encargo de respuesta a incidentes, los activos de la propia organización o un laboratorio aislado). Las credenciales y la telemetría de un cliente son datos sensibles: la herramienta se despliega en una máquina dedicada, registra cada consulta por caso y nunca instala nada en los equipos del cliente.

## Licencia y atribución

Obra derivada de **[ARTEX](https://github.com/BaaRai/ARTEX)**, bajo **GNU AGPL-3.0** (ver [`LICENSE`](LICENSE) y [`NOTICE`](NOTICE)). La AGPL exige que, si se ofrece una versión modificada a usuarios a través de la red, se publique a esos usuarios el código fuente completo.
