// Text catalog for the doorman's pages (approval, progress, code, result, history).
// Two languages: "en" (default) and "es". Chosen with `ui.locale` in the configuration.
// Each language is a function of the agent's name (agent.name) that returns plain strings and small functions:
// the grammar around the name ("Test Agent’s Chrome", "el Chrome de Test Agent", "del agente") stays inside the language.
// No HTML here: the page escapes every string when it renders it.
// Both versions must have exactly the same keys (checked by test/01-unit.test.js).

export const LOCALES = Object.freeze(['en', 'es']);
export const DEFAULT_LOCALE = 'en';

const cap = (s) => s.charAt(0).toUpperCase() + s.slice(1);

function en(name) {
  const Name = cap(name);
  const poss = `${name}’s`;
  return {
    lang: 'en',
    dateLocale: 'en-GB',
    brand: 'Doorman',
    // Status pill (top right).
    state: {
      pending: 'Needs your approval',
      working: 'Signing in',
      needs_otp: 'Code needed',
    },
    // Request card. `asks`: [before, after] the agent's name, which is shown in bold.
    asks: ['', ' wants to sign in to'],
    asksAuto: ['', ' is signing in with your remembered password to'],
    verified: 'Verified address',
    registered: 'Registered site',
    reasonLabel: `Reason given by ${name}`,
    deliveryLabel: 'Delivery',
    deliverySession: `The open session (cookies only), to ${poss} Chrome.`,
    actionLabel: 'Action',
    deliveryAction: (action) => `“${action}”: the doorman runs it and gives ${name} only the result.`,
    requestLabel: 'Request',
    expiresLabel: 'Expires',
    expiresIn: (mins) => `in ${mins} min`,
    // Preview.
    previewNow: 'The site right now',
    previewTitle: 'Preview',
    previewAlt: (site) => `Preview of the sign-in page (${site})`,
    previewCaption: 'Fresh screenshot taken by the doorman, with nothing typed. Your details go here if you approve.',
    previewSlow: 'The site is slow and the preview wasn’t ready in time. Reload this page in a few seconds to see it.',
    previewOmitted: {
      origin_mismatch: 'The site redirected to an address that isn’t registered. If you approve, the doorman will stop without typing anything.',
      form_action_mismatch: 'The site’s form sends the data to a different address. If you approve, the doorman will stop without typing anything.',
      field_in_frame: 'The form is inside a frame (iframe). If you approve, the doorman will stop without typing anything.',
      navigation_failed: 'The doorman couldn’t open the site to show it to you: it may be down.',
      site_timeout: 'The site took too long to load to show it to you.',
      preview_failed: 'The preview couldn’t be taken.',
    },
    autoSkipped: {
      daily_limit: (max) =>
        `A password is already remembered for this site, but today’s limit of automatic sign-ins was reached (${max} in 24 hours): this time your approval is needed.`,
      last_auto_failed:
        'A password is already remembered for this site, but the last automatic sign-in didn’t finish well: this time your approval is needed. If it works, the next one is automatic again.',
    },
    // Credentials form.
    password: 'Password',
    rememberTitle: 'Remember on this Mac',
    rememberText: `Next time ${name} signs in without asking and tells you each time. Stored encrypted in the doorman (${name} can’t read it). Forget it whenever you want.`,
    approve: 'Approve and sign in',
    reject: 'Reject',
    ifApprove: 'If you approve',
    ifApproveBrowser: `The doorman signs in with its own browser. ${Name} never sees your credentials.`,
    ifApproveForgetRemember: 'Your credentials are forgotten when it finishes, unless you tick “Remember”.',
    ifApproveForgetOnce: 'Your credentials are used once and forgotten when it finishes.',
    ifApproveSteps: 'This page shows each step and a screenshot of the site. Keep it open until it says Done or asks for a code.',
    approveTitle: (site) => `Approve sign-in · ${site}`,
    // SMS code.
    otpTitle: (site) => `Code · ${site}`,
    otpLabel: 'SMS code',
    otpHint: 'The site sent a code to your phone.',
    otpWhyAuto: `The site is asking for the code it sent you by SMS. ${Name} signed in with your remembered password and can’t continue without it.`,
    otpSend: 'Send code',
    cancel: 'Cancel',
    // Progress.
    progressTitle: 'Signing in…',
    progressHeading: 'Signing in',
    autoRefresh: 'This page updates on its own.',
    stepApproved: 'Approved',
    stepRemembered: 'Using your remembered password',
    stepOpening: (site) => `Opening ${site}`,
    stepSigningIn: 'Signing in with your details',
    stepChecking: 'Checking your password isn’t left visible',
    stepAction: 'Running the action',
    stepHandoff: `Handing the session to ${name}`,
    stepStatus: { done: 'Done', current: 'In progress', failed: 'Failed', todo: 'Pending' },
    // Screenshots from the browser that signs in.
    shotLogin: 'The site before anything was typed',
    shotFail: 'Where it stopped',
    shotUnavailable: 'Not available.',
    shotOmitted: {
      secret_visible: 'Not shown: your password or username was visible in the image.',
      ocr_unavailable: 'Not shown: there is no OCR to check it first.',
      ocr_failed: 'Not shown: the OCR couldn’t check it.',
      capture_failed: 'The screenshot couldn’t be taken.',
    },
    // Result: [title, message].
    final: {
      delivered: ['Done', `The session is open in ${poss} Chrome. You can close this page.`],
      completed: ['Done', `The doorman ran the action and gave ${name} only the result.`],
      blocked: ['Blocked', `The doorman detected that the site exposes the password or the username. Nothing was given to ${name}.`],
      failed: ['Sign-in failed', 'Nothing was handed over.'],
      expired: ['Expired', `The request expired. Ask ${name} for a new one.`],
      rejected: ['Rejected', 'You rejected the request. Nothing was done.'],
      cancelled: ['Cancelled', 'The request was cancelled.'],
    },
    // Why it failed. {user} is how the username field is named (fields[kind].noun).
    reasons: {
      navigation_failed: 'The site couldn’t be opened.',
      site_timeout: 'The site took too long to respond.',
      origin_mismatch: 'The site redirected to an address that isn’t registered. The doorman stopped for safety.',
      form_action_mismatch: 'The site’s form was sending the data to a different address. For safety the doorman typed nothing.',
      field_in_frame: 'The form was inside a frame (iframe). For safety the doorman typed nothing.',
      login_timeout:
        'The site showed neither an open session nor an error in time. It may have asked for something else (another screen, a captcha) or be slow.',
      login_rejected: 'The site rejected {user} or the password.',
      otp_rejected: 'The site didn’t accept the code.',
      'input_mismatch:username': 'The site changed {user} while it was typed (cut it or reformatted it), so the doorman sent nothing.',
      'input_mismatch:password': 'The site didn’t receive the full password (it cut it while typing), so the doorman sent nothing.',
      input_mismatch: 'The site changed what the doorman typed, so it sent nothing.',
      otp_timeout: 'The code didn’t arrive in time.',
      no_session_cookie: 'It signed in, but the session cookie to hand over never appeared.',
      no_session_storage: 'It signed in, but the stored session to hand over never appeared.',
      handoff_failed: `The session couldn’t be placed in ${poss} Chrome. Check that it’s open.`,
      no_target_configured: `No Chrome is set up for ${name} to receive the session.`,
      action_not_registered: 'The requested action isn’t registered.',
      too_many_failures: 'There were too many invalid attempts.',
      cancelled_by_agent: `${Name} cancelled the request.`,
      leak_detected: 'The site exposed the password or the username.',
      shutdown: 'The doorman restarted.',
      aborted: 'The request was closed.',
      internal_error: 'Internal doorman error.',
    },
    reasonCode: 'Reason code',
    rememberedTitle: 'Remembered on this Mac.',
    rememberedText: `Next time ${name} signs in without asking and tells you each time.`,
    rememberedLink: 'See the history or forget it',
    forgottenNote: `The remembered password no longer works, so the doorman forgot it. ${Name} will send you a link to approve.`,
    fallbackNote: `This time ${name} will send you a link to approve.`,
    summaryRequest: 'Request',
    summaryAuto: 'Sign-in with your remembered password',
    // Simple pages: [title, message].
    invalidSubmit: ['Request not valid', 'This submission couldn’t be verified. Open the link from your chat again.'],
    linkExpired: ['Link expired', `This link has expired. Ask ${name} for a new one.`],
    linkUsed: ['Link already used', 'This link works only once and has already been used.'],
    rejectedPage: ['Rejected', 'Nothing was done. You can close this page.'],
    unavailable: ['Not available', 'Remembered passwords are turned off in this doorman.'],
    phoneOnly: ['Only from your phone', 'The history opens only from the phone you approved with while ticking “Remember on this Mac”.'],
    badHost: ['Host not allowed', 'This service only answers at its configured address.'],
    unauthorized: ['Not authorized', 'Only the owner can approve.'],
    methodNotAllowed: ['Method not allowed', 'Use the page.'],
    notFound: ['Not found', 'Nothing here.'],
    badLink: ['Link not valid', 'This link doesn’t exist or was removed.'],
    internalError: ['Error', 'Internal error.'],
    // History of remembered passwords.
    historyPageTitle: 'Remembered passwords · Doorman',
    historyEyebrow: 'Remembered on this Mac',
    historyHeading: 'Remembered passwords',
    historyEmpty: 'No passwords are remembered.',
    historySaved: 'Saved',
    historyLastUsed: 'Last sign-in',
    historyAutoLabel: 'Automatic',
    historyAuto: (n, max) => `${n} of ${max} in 24 h`,
    historyNextAsks: 'next one asks for approval',
    forget: 'Forget',
    forgetAll: 'Forget all',
    forgotten: (n) => (n === 1 ? 'Done: it’s forgotten.' : n > 1 ? `Done: ${n} passwords forgotten.` : 'There was nothing to forget.'),
    historyEvents: 'Recent activity',
    historyNoEvents: 'No activity yet.',
    historyNote: (max) =>
      `${Name} tells you about every automatic sign-in. At most ${max} per site every 24 hours; if the site rejects a remembered password, the doorman forgets it.`,
    eventSaved: 'Saved: you approved with “Remember on this Mac” ticked',
    eventAuto: `${Name} signed in with the remembered password`,
    eventAutoFailed: (why) => `Automatic sign-in that didn’t finish well: ${why}`,
    eventForgotten: 'Forgotten',
    eventForgottenBy: {
      owner: 'You forgot it',
      agent: `${Name} forgot it`,
      rejected: 'The site rejected it: forgotten',
      leak: 'The site exposed your details: forgotten',
      unreadable: 'It couldn’t be read: forgotten',
    },
    // Username kinds (usernameKind): label, how it is named in messages, hint and error.
    fields: {
      text: { label: 'Username', noun: 'the username', hint: '', title: '', error: 'Enter your username.' },
      rut: {
        label: 'RUT',
        noun: 'the RUT',
        hint: 'Chilean ID number. Dots and hyphen are optional.',
        title: 'RUT with or without dots and hyphen, for example 12.345.678-5 or 123456785',
        error: 'That RUT isn’t valid: check the digits and the check digit. Dots and hyphen are optional.',
      },
      email: { label: 'Email', noun: 'the email', hint: '', title: '', error: 'That email isn’t valid.' },
      number: {
        label: 'User number',
        noun: 'the user number',
        hint: '',
        title: '',
        error: 'That number isn’t valid: use digits only (dots, hyphens or spaces are fine).',
      },
    },
  };
}

function es(name) {
  const Name = cap(name);
  // With a name that starts with "el" ("el agente"): "del agente", "al agente".
  const m = /^el\s+/i.exec(name);
  const rest = m ? name.slice(m[0].length) : null;
  const de = rest ? `del ${rest}` : `de ${name}`;
  const a = rest ? `al ${rest}` : `a ${name}`;
  return {
    lang: 'es',
    dateLocale: 'es-CL',
    brand: 'Doorman',
    state: {
      pending: 'Espera tu aprobación',
      working: 'Iniciando sesión',
      needs_otp: 'Falta el código',
    },
    asks: ['', ' pide entrar a'],
    asksAuto: ['', ' entra con tu clave recordada a'],
    verified: 'Dirección verificada',
    registered: 'Sitio registrado',
    reasonLabel: `Para qué, según ${name}`,
    deliveryLabel: 'Entrega',
    deliverySession: `La sesión ya abierta (solo cookies) al Chrome ${de}.`,
    actionLabel: 'Acción',
    deliveryAction: (action) => `«${action}»: Doorman la ejecuta y le entrega solo el resultado ${a}.`,
    requestLabel: 'Solicitud',
    expiresLabel: 'Vence',
    expiresIn: (mins) => `en ${mins} min`,
    previewNow: 'Así se ve ahora el sitio',
    previewTitle: 'Vista previa',
    previewAlt: (site) => `Vista previa del login (${site})`,
    previewCaption: 'Captura recién tomada por Doorman, sin nada escrito: ahí escribirá tus datos si apruebas.',
    previewSlow: 'El sitio está lento y la vista previa no alcanzó a estar lista. Recarga la página en unos segundos para verla.',
    previewOmitted: {
      origin_mismatch: 'El sitio llevó a una dirección que no está registrada. Si apruebas, Doorman se detendrá sin escribir nada.',
      form_action_mismatch: 'El formulario del sitio envía los datos a otra dirección. Si apruebas, Doorman se detendrá sin escribir nada.',
      field_in_frame: 'El formulario está dentro de un marco (iframe). Si apruebas, Doorman se detendrá sin escribir nada.',
      navigation_failed: 'No pude abrir el sitio para mostrártelo: puede estar caído.',
      site_timeout: 'El sitio tardó demasiado en cargar para mostrártelo.',
      preview_failed: 'No se pudo tomar la vista previa.',
    },
    autoSkipped: {
      daily_limit: (max) =>
        `Ya hay una clave recordada para este sitio, pero hoy se usó el máximo de entradas automáticas (${max} en 24 horas): esta vez se pide tu aprobación.`,
      last_auto_failed:
        'Ya hay una clave recordada para este sitio, pero la última entrada automática no terminó bien: esta vez se pide tu aprobación. Si entra bien, la próxima vuelve a ser automática.',
    },
    password: 'Clave',
    rememberTitle: 'Recordar en este Mac',
    rememberText: `La próxima vez ${name} entra sin pedirte aprobación y te avisa cada vez. Queda cifrada en Doorman (${name} no puede leerla) y la olvidas cuando quieras.`,
    approve: 'Aprobar y entrar',
    reject: 'Rechazar',
    ifApprove: 'Si apruebas',
    ifApproveBrowser: `Doorman entra con su propio navegador. ${Name} nunca ve tus credenciales.`,
    ifApproveForgetRemember: 'Olvida tus credenciales al terminar, salvo que marques «Recordar».',
    ifApproveForgetOnce: 'Usa tus credenciales una sola vez y las olvida al terminar.',
    ifApproveSteps: 'Verás cada paso y una captura del sitio. La página se actualiza sola: no la cierres hasta que diga Listo o te pida el código.',
    approveTitle: (site) => `Aprobar acceso · ${site}`,
    otpTitle: (site) => `Código · ${site}`,
    otpLabel: 'Código SMS',
    otpHint: 'El sitio envió un código a tu teléfono.',
    otpWhyAuto: `El sitio pide el código que te llegó por SMS. ${Name} entró con tu clave recordada y no puede seguir sin él.`,
    otpSend: 'Enviar código',
    cancel: 'Cancelar',
    progressTitle: 'Iniciando sesión…',
    progressHeading: 'Iniciando sesión',
    autoRefresh: 'Esta página se actualiza sola.',
    stepApproved: 'Aprobado',
    stepRemembered: 'Con tu clave recordada',
    stepOpening: (site) => `Abriendo ${site}`,
    stepSigningIn: 'Entrando con tus datos',
    stepChecking: 'Revisando que tu clave no quede a la vista',
    stepAction: 'Ejecutando la acción',
    stepHandoff: `Entregando la sesión ${a}`,
    stepStatus: { done: 'Hecho', current: 'En curso', failed: 'Falló', todo: 'Pendiente' },
    shotLogin: 'Así se veía el sitio antes de escribir nada',
    shotFail: 'Dónde se quedó',
    shotUnavailable: 'No está disponible.',
    shotOmitted: {
      secret_visible: 'No la muestro: en la imagen aparecía tu clave o tu RUT.',
      ocr_unavailable: 'No la muestro: no hay OCR para revisarla antes.',
      ocr_failed: 'No la muestro: el OCR no pudo revisarla.',
      capture_failed: 'No se pudo tomar la captura.',
    },
    final: {
      delivered: ['Listo', `La sesión quedó abierta en el Chrome ${de}. Puedes cerrar esta página.`],
      completed: ['Listo', `Doorman ejecutó la acción y le entregó solo el resultado ${a}.`],
      blocked: ['Bloqueado', `Doorman detectó que el sitio expone la clave o el usuario. No le entregó nada ${a}.`],
      failed: ['No se pudo', 'El inicio de sesión falló. No se entregó nada.'],
      expired: ['Vencido', `La solicitud venció. Pídele ${a} una nueva.`],
      rejected: ['Rechazado', 'Rechazaste la solicitud. No se hizo nada.'],
      cancelled: ['Cancelado', 'La solicitud se canceló.'],
    },
    reasons: {
      navigation_failed: 'No se pudo abrir el sitio.',
      site_timeout: 'El sitio tardó demasiado en responder.',
      origin_mismatch: 'El sitio llevó a una dirección que no está registrada. Por seguridad, Doorman se detuvo.',
      form_action_mismatch: 'El formulario del sitio enviaba los datos a otra dirección. Por seguridad, Doorman no escribió nada.',
      field_in_frame: 'El formulario estaba dentro de un marco (iframe). Por seguridad, Doorman no escribió nada.',
      login_timeout:
        'El sitio no mostró ni la sesión abierta ni un error a tiempo. Puede que haya pedido algo más (otra pantalla, un captcha) o que esté lento.',
      login_rejected: 'El sitio rechazó {user} o la clave.',
      otp_rejected: 'El sitio no aceptó el código.',
      'input_mismatch:username': 'El sitio cambió {user} al escribirlo (lo cortó o le cambió el formato), así que Doorman no envió nada.',
      'input_mismatch:password': 'El sitio no recibió la clave completa (la cortó al escribirla), así que Doorman no envió nada.',
      input_mismatch: 'El sitio cambió lo que escribió Doorman, así que no envió nada.',
      otp_timeout: 'El código no llegó a tiempo.',
      no_session_cookie: 'Entró, pero no apareció la cookie de sesión que había que entregar.',
      no_session_storage: 'Entró, pero no apareció la sesión guardada que había que entregar.',
      handoff_failed: `No se pudo dejar la sesión en el Chrome ${de}. Revisa que esté abierto.`,
      no_target_configured: `No hay un Chrome ${de} configurado para recibir la sesión.`,
      action_not_registered: 'La acción pedida no está registrada.',
      too_many_failures: 'Hubo demasiados intentos inválidos.',
      cancelled_by_agent: `${Name} canceló la solicitud.`,
      leak_detected: 'El sitio dejó ver la clave o el usuario.',
      shutdown: 'Doorman se reinició.',
      aborted: 'La solicitud se cerró.',
      internal_error: 'Error interno de Doorman.',
    },
    reasonCode: 'Motivo',
    rememberedTitle: 'Quedó recordada en este Mac.',
    rememberedText: `La próxima vez ${name} entra sin pedirte aprobación y te avisa cada vez.`,
    rememberedLink: 'Ver el historial u olvidarla',
    forgottenNote: `La clave recordada ya no sirve, así que Doorman la olvidó. ${Name} te mandará un enlace para aprobar.`,
    fallbackNote: `Esta vez ${name} te mandará un enlace para aprobar.`,
    summaryRequest: 'Solicitud',
    summaryAuto: 'Entrada con tu clave recordada',
    invalidSubmit: ['Solicitud no válida', 'No se pudo verificar este envío. Vuelve a abrir el enlace desde tu chat.'],
    linkExpired: ['Enlace vencido', `Este enlace ya venció. Pídele ${a} uno nuevo.`],
    linkUsed: ['Enlace ya usado', 'Este enlace es de un solo uso y ya se usó.'],
    rejectedPage: ['Rechazado', 'No se hizo nada. Puedes cerrar esta página.'],
    unavailable: ['No disponible', 'Las claves recordadas están apagadas en este Doorman.'],
    phoneOnly: ['Solo desde tu teléfono', 'El historial se abre solo desde el teléfono con el que aprobaste marcando «Recordar en este Mac».'],
    badHost: ['Host no permitido', 'Este servicio solo responde en su dirección configurada.'],
    unauthorized: ['No autorizado', 'Solo el dueño puede aprobar.'],
    methodNotAllowed: ['Método no permitido', 'Usa la página.'],
    notFound: ['No encontrado', 'Nada por aquí.'],
    badLink: ['Enlace no válido', 'Este enlace no existe o ya fue eliminado.'],
    internalError: ['Error', 'Error interno.'],
    historyPageTitle: 'Claves recordadas · Doorman',
    historyEyebrow: 'Recordadas en este Mac',
    historyHeading: 'Claves recordadas',
    historyEmpty: 'No hay claves recordadas.',
    historySaved: 'Guardada',
    historyLastUsed: 'Última entrada',
    historyAutoLabel: 'Automáticas',
    historyAuto: (n, max) => `${n} de ${max} en 24 h`,
    historyNextAsks: 'la próxima pide aprobación',
    forget: 'Olvidar',
    forgetAll: 'Olvidar todas',
    forgotten: (n) => (n === 1 ? 'Listo: la olvidé.' : n > 1 ? `Listo: olvidé ${n} claves.` : 'No había nada que olvidar.'),
    historyEvents: 'Últimos movimientos',
    historyNoEvents: 'Todavía no hay movimientos.',
    historyNote: (max) =>
      `Cada entrada automática te la avisa ${name}. Máximo ${max} por sitio cada 24 horas; si el sitio rechaza una clave recordada, Doorman la olvida.`,
    eventSaved: 'Guardada: aprobaste marcando «Recordar en este Mac»',
    eventAuto: `${Name} entró con la clave recordada`,
    eventAutoFailed: (why) => `Entrada automática que no terminó bien: ${why}`,
    eventForgotten: 'Olvidada',
    eventForgottenBy: {
      owner: 'La olvidaste',
      agent: `${Name} la olvidó`,
      rejected: 'El sitio la rechazó: olvidada',
      leak: 'El sitio dejó ver tus datos: olvidada',
      unreadable: 'No se pudo leer: olvidada',
    },
    fields: {
      text: { label: 'Usuario', noun: 'el usuario', hint: '', title: '', error: 'Escribe tu usuario.' },
      rut: {
        label: 'RUT',
        noun: 'el RUT',
        hint: 'Con o sin puntos y guion, como prefieras.',
        title: 'RUT con o sin puntos y guion, por ejemplo 12.345.678-5 o 123456785',
        error: 'Ese RUT no es válido: revisa los números y el dígito verificador. Puedes escribirlo con o sin puntos y guion.',
      },
      email: { label: 'Correo', noun: 'el correo', hint: '', title: '', error: 'Ese correo no es válido.' },
      number: {
        label: 'Número de usuario',
        noun: 'el número de usuario',
        hint: '',
        title: '',
        error: 'Ese número no es válido: usa solo dígitos (puede llevar puntos, guiones o espacios).',
      },
    },
  };
}

const CATALOGS = { en, es };
// The agent's name when the configuration has no agent.name.
export const DEFAULT_AGENT_NAME = Object.freeze({ en: 'the agent', es: 'el agente' });

// Texts in the requested language for an agent with that name. An unknown language falls back to the default (the
// configuration already validates it).
export function messagesFor(locale, agentName) {
  const loc = LOCALES.includes(locale) ? locale : DEFAULT_LOCALE;
  const name = agentName || DEFAULT_AGENT_NAME[loc];
  return { ...CATALOGS[loc](name), agent: name, Agent: cap(name) };
}
