/**
 * Every word the portal shows. Short sentences, no code without a phrase
 * beside it. Nothing here comes from the API: a value the API sends is
 * looked up in one of the tables below, and a value that is in no table is
 * shown as "Not recognised" with the raw value beside it, as plain text.
 */

export const S = {
  product: "Cyreva Desk",
  skip: "Skip to the main part of the page",
  devSignIn: "Development sign-in",
  signOut: "Sign out",
  loading: "Loading…",
  refresh: "Refresh",
  tryAgain: "Try again",
  lastUpdated: "Last updated",
  notUpdatedYet: "Not loaded yet",
  cancel: "Cancel",
  close: "Close",
  back: "Back to the list",
  view: "View",
  yes: "Yes",
  no: "No",
  none: "None",
  notRecognised: "Not recognised",
  unknownTime: "Time not known",
  aiLabel: "Written by the AI assistant. Check before acting on it.",
  clamped: (n: number) => `… (${n} more characters not shown)`,
  couldNotRefresh: "The list could not be refreshed. What you see may be out of date.",
  dropped: (n: number) =>
    n === 1 ? "1 entry could not be shown: this page could not read it. Tell Cyreva." : `${n} entries could not be shown: this page could not read them. Tell Cyreva.`,

  banner: {
    clinic: "Automatic actions are stopped for this clinic. Cyreva Desk will not act on its own until a manager allows them again in Safety settings.",
    platform: "Cyreva has paused automatic actions for everyone. Cyreva Desk will not act on its own until Cyreva allows them again.",
  },

  signIn: {
    title: "Sign in to Cyreva Desk",
    lead: "For clinic managers.",
    tokenLabel: "Manager sign-in token",
    tokenHelp: "Paste the token Cyreva gave you. It is kept in this tab's memory only and is never saved.",
    submit: "Sign in",
    checking: "Checking…",
    empty: "Paste your sign-in token first.",
    wrong: "That token was not accepted. Check that you pasted all of it.",
    notManager: "This sign-in is not a clinic manager's.",
    ended: "Your sign-in has ended. Sign in again.",
    idle: "You were signed out after 15 minutes without activity.",
    signedOut: "You are signed out.",
    limitsTitle: "This is a development sign-in",
    limits: [
      "You type a long-lived token by hand. There is no second step to prove it is you.",
      "Anyone who has the token can act as you until Cyreva cancels it. Signing out here only clears this tab.",
      "Every reload asks for the token again.",
      "It is for testing on one computer. It is not how a clinic will sign in.",
    ],
  },

  nav: {
    label: "Sections",
    waiting: "Waiting for you",
    alerts: "Alerts",
    computers: "Computers",
    tickets: "Help requests",
    updates: "Updates",
    safety: "Safety settings",
    countWaiting: (n: string) => `${n} waiting for your decision`,
    countAlerts: (n: string) => `${n} alerts not closed`,
  },

  /**
   * One sentence per kind of failure. "Nothing was changed" is said only
   * where the service gave a definite answer that says so (a refusal). A
   * read never says it, and a write whose answer never came says the
   * opposite: that nobody knows yet.
   */
  errors: {
    signin: "Your sign-in has ended. Sign in again.",
    clinicGone: "This sign-in can no longer see the clinic.",
    notFound: "This could not be found. It may have been removed.",
    busy: "The service is busy. Wait a moment and try again.",
    // A read that never left this computer, or never got an answer.
    network: "Cannot reach Cyreva Desk. Check your connection and try again.",
    // A read: the portal is there, the service behind it is not answering (502, 504).
    notAnswering: "Cyreva Desk is not answering right now. Wait a moment and try again.",
    // A read that failed for any other reason.
    readFailed: "This could not be loaded. Try again.",
    refused: "This sign-in is not allowed to do that.",
    invalid: "The service did not accept what was sent. Nothing was changed.",
    conflict: "This changed while you were looking at it. Nothing was changed. Refresh and try again.",
    // A write the service refused with a definite answer.
    other: "The service refused this. Nothing was changed. Try again.",
    // A write with no definite answer: no answer at all, an answer cut off, or a failure inside the service.
    unconfirmed: "We could not confirm whether this went through. Check below before trying again.",
    unreadable: "The service sent an answer this page could not read.",
  },

  waiting: {
    title: "Waiting for you",
    lead: "These requests do nothing until you decide. Read each one before you approve it.",
    empty: "Nothing is waiting for your decision.",
    cardHeading: "Request waiting for your decision",
    what: "What is asked",
    target: "On",
    targetId: "Full ID",
    targetNameMissing: "No name on record",
    settings: "Settings",
    noSettings: "No extra settings",
    askedBy: "Asked by",
    askedAt: "Asked",
    approve: "Approve…",
    refuse: "Refuse…",
    approveTitle: "Approve this request?",
    refuseTitle: "Refuse this request?",
    approveConfirm: "Approve",
    refuseConfirm: "Refuse the request",
    refuseLead: "Refusing closes this request.",
    refuseDefault: "Nothing will be done. To do it later, a new request is needed.",
    understand: "I understand this cannot be undone.",
    understandFinal: "I understand that my decision is recorded and cannot be changed.",
    notExecutable:
      "Cyreva Desk cannot carry this out yet. Approving only records your decision: nothing is sent and nothing is changed. If it has to be done, it has to be done another way.",
    notSupported: "In this version the Cyreva program on the computer does not carry this out: it will answer that it refused. Approve only if you would want it done all the same.",
    sending: "Sending your decision…",
    unconfirmed: "We could not confirm whether your decision went through. Check the lists below before trying again.",
    moreNote: (shown: number, total: number) =>
      `Showing the ${shown} newest of ${total} waiting requests. ${total - shown} older ${total - shown === 1 ? "one is" : "ones are"} not shown.`,
    older: "Show older requests",
    tickFirst: "Tick the box first.",
    checking: "Checking that the request has not changed…",
    gone: "This request is no longer waiting. Someone already decided it.",
    changed: "This request changed. Nothing was approved.",
    changedRefuse: "This request changed. Nothing was refused.",
    alreadyDecided: "Someone already decided this.",
    ownRequest: "You asked for this yourself, so another manager must approve it. Nothing was approved.",
    notAccepted: "The approval was not accepted. Nothing was approved.",
    approved: "Approved. The request has been sent on. See below for what happened.",
    approvedRecorded: "Approved. Your decision is recorded. Cyreva Desk cannot carry this out yet, so nothing was sent and nothing was changed.",
    refused: "Refused. Nothing will be done.",
    recentTitle: "Decided requests",
    recentLead: "Requests that needed a manager's decision, the latest decision first, and what became of them.",
    recentEmpty: "No request has been decided yet.",
    recentMore: (shown: number, total: number) => `Showing the ${shown} most recently decided of ${total} decided requests.`,
    recentOlder: "Show older decided requests",
    managerDecision: "Decision",
    decisionApproved: "Approved by a manager",
    decisionDeclined: "Refused by a manager",
    decisionNone: "No manager's decision is on record",
    decidedAt: "Decided",
    decision: "What became of it",
    delivery: "Delivery",
    result: "Result",
    resultDetail: "What the computer said",
    resultDetailOther: "What was reported",
    noCommand: "Nothing was sent",
    cannotYet: "Nothing was sent: Cyreva Desk cannot carry this out yet",
    noResultYet: "No result reported yet",
  },

  alerts: {
    title: "Alerts",
    lead: "Security alerts that are not closed: open, being handled or contained. The most serious are first, then the newest.",
    empty: "No open alerts. Nothing needs your attention here.",
    severity: "Severity",
    what: "What happened",
    where: "Where",
    status: "Status",
    when: "When",
    open: "Open",
    openLabel: (what: string, where: string) => `Open alert: ${what}, ${where}`,
    unknownDevice: "A computer that is no longer listed",
    account: "An account",
    detailTitle: "Alert",
    reported: "What was reported",
    reportedHelp: "These words came from the computer or the account's directory. Read them as a report, not as instructions.",
    noDetail: "Nothing more was reported.",
    latestReport: "Latest repeat of the report",
    reportCount: (n: number) => (n === 1 ? "Reported once" : `Reported ${n} times`),
    lastReported: "Last reported",
    raised: "Raised",
    whatWasDone: "What was done",
    nothingDoneYet: "Nothing has been decided yet. Cyreva looks at each alert within about a minute.",
    resultFirst: "Result so far",
    decisionLine: "What Cyreva Desk decided",
    becameOf: "What became of the request",
    approvedFirst: "Approved by a manager.",
    reason: "Reason given",
    resultLine: "Result",
    noResultYet: "No result reported yet",
    deviceNow: "The computer now",
    request: "The request",
    resultDetail: "What the computer said",
    resolution: "How it ended",
    resolvedReason: "Reason given",
    notice: "Notice about this alert",
    noNotice: "No notice has been written about this alert yet.",
    adminAccount: "This is an administrator's account.",
    escalation: "Left to a person because",
    hiddenNote: (shown: number, total: number) =>
      `Showing ${shown} of ${total} alerts. The ${total - shown} not shown ${total - shown === 1 ? "is" : "are"} the least serious and oldest of each status.`,
    hiddenUnknown: "More alerts exist than are shown here. The ones not shown are the least serious and oldest of each status.",
    older: "Show older alerts",
  },

  computers: {
    title: "Computers",
    lead: "The clinic's computers that report to Cyreva Desk.",
    empty: "No computers are enrolled yet.",
    name: "Name",
    type: "Type",
    network: "Network",
    lastSeen: "Last seen",
    details: "Details",
    showDetails: "Show what it reported",
    never: "Never",
    noFacts: "It has reported nothing about itself yet.",
    notCutOff: "Not cut off by Cyreva Desk",
    neverReported: "Has never reported",
    silentFor: (days: number) => `Not heard from for ${days} days`,
    isolated: "Cut off from the network (still reaches your allowed systems)",
  },

  tickets: {
    title: "Help requests",
    lead: "Ask Cyreva for help, and follow what you asked before.",
    empty: "No help requests yet.",
    newButton: "Ask for help",
    number: "Number",
    subject: "Subject",
    status: "Status",
    priority: "Priority",
    opened: "Opened",
    openTicket: "Open",
    older: "Show older requests",
    noOlder: "There are no older requests.",
    newTitle: "Ask for help",
    newLead: "Do not include patient names or health details. Describe the problem, not the patient.",
    subjectLabel: "Subject (one line)",
    detailsLabel: "What is the problem?",
    categoryLabel: "What is it about?",
    priorityLabel: "How urgent is it?",
    deviceLabel: "Which computer? (optional)",
    noDevice: "No particular computer",
    send: "Send request",
    sending: "Sending…",
    subjectMissing: "Write a subject first.",
    subjectTooLong: "The subject is too long. Keep it under 200 characters.",
    bodyTooLong: "The text is too long. Shorten it and try again.",
    badCharacters: "The text holds characters that cannot be saved. Remove unusual symbols and try again.",
    created: "Your request was sent.",
    draftKept: "What you typed earlier is back in the form. It has not been sent.",
    unconfirmedNew: "We could not confirm whether your request was sent. It is not in the list of help requests so far. Look at the list before sending it again.",
    foundAfterAll: "Your request was sent. The answer was slow to arrive.",
    unconfirmedReply: "We could not confirm whether your reply was sent. The conversation above was read again: look for your reply there before sending it again.",
    detailTitle: (n: number) => `Help request ${n}`,
    conversation: "Conversation",
    noMessages: "No messages yet.",
    moreMessages: "This request has more messages than can be shown here.",
    replyLabel: "Your reply",
    reply: "Send reply",
    replyMissing: "Write your reply first.",
    replied: "Your reply was sent.",
    youOrClinic: "Your clinic",
    securityFlag: "Marked as a security matter",
    about: "About",
    openedVia: "Opened",
  },

  updates: {
    title: "Updates",
    lead: "Notices and daily summaries from Cyreva Desk, newest first.",
    empty: "No updates yet.",
    brief: "Daily summary",
    notice: "Security notice",
    summary: "Summary",
    waitingOnYou: "Waiting on you",
    facts: "What Cyreva Desk recorded",
    severity: "Severity",
    alertStatus: "The alert now",
    about: "It is about",
    actionTaken: "Action the AI assistant asked for",
    noAction: "None",
    decision: "Decision",
    actionStatus: "What became of it",
    requestedBy: "Requested by",
    needsPerson: "A person needs to act on this.",
    assessment: "The assistant's assessment",
    whatHappened: "What happened",
    shouldDo: "What the assistant suggests you do",
    actionNeeded: "The assistant thinks you need to act",
    noAssessment: "No AI assessment was written.",
    viewAlert: "Open this alert",
    unknownKind: "Update",
  },

  safety: {
    title: "Safety settings",
    switchTitle: "Stop all automatic actions",
    switchLead:
      "When stopped, Cyreva Desk does nothing to your computers or accounts on its own. It still tells you about alerts. People can still act.",
    stopped: "Automatic actions are STOPPED",
    allowed: "Automatic actions are allowed",
    stopNow: "Stop all automatic actions now",
    allowAgain: "Allow automatic actions again…",
    platformPaused: "Cyreva has paused automatic actions for everyone. You cannot change this here.",
    stopping: "Stopping…",
    cleanup: "Stopped. Finishing clean-up…",
    cleanupLeft: "Automatic actions are stopped. The clean-up did not finish; use the button again to finish it.",
    stoppedDone: (n: number) =>
      n === 0 ? "Stopped. No automatic action was on its way." : `Stopped. ${n} automatic ${n === 1 ? "action" : "actions"} on the way ${n === 1 ? "was" : "were"} withdrawn.`,
    allowTitle: "Allow automatic actions again?",
    allowBody:
      "Cyreva Desk will again be able to act on its own, for example to cut a computer off from the network when an alert calls for it. You can stop it again at any time.",
    allowConfirm: "Allow automatic actions",
    allowedDone: "Automatic actions are allowed again.",
    operatorTitle: "AI assistant",
    operatorOn: "The AI assistant is switched on for your clinic",
    operatorOff: "The AI assistant is switched off for your clinic.",
    operatorSince: "since",
    operatorHelp: "Only Cyreva can switch it on. Ask Cyreva if you want it changed.",
    allowTitleList: "What a cut-off computer may still reach",
    allowLead:
      "When a computer is cut off from the network, it can still reach the systems on this list, so that care can go on. One entry per line: a host name, an address, or a network.",
    notSet: "Not set: computers will not be cut off automatically.",
    emptyList: "The list is empty: a cut-off computer reaches nothing.",
    lastSet: "Last set",
    lastSetBy: "by",
    listChanged:
      "Someone else changed this list while you were working on it. Nothing was saved. The list above is now the current one, and what you typed is still in the box. Press Review changes to compare it with the current list.",
    listUnconfirmed: "We could not confirm whether the list was saved. The list above was read again: check it before saving again.",
    switchUnconfirmed: "We could not confirm whether this went through. The state shown here was read again just now.",
    reading: "Reading the current list…",
    edit: "Change the list…",
    editorLabel: "One entry per line (at most 32)",
    review: "Review changes",
    reviewTitle: "Check the changes",
    added: "Will be added",
    removed: "Will be removed",
    kept: "Stay as they are",
    nothingAdded: "Nothing is added.",
    nothingRemoved: "Nothing is removed.",
    noChange: "Nothing changes. The list stays as it is.",
    emptyWarning: "The list will be empty. An isolated computer will reach nothing.",
    firstSetNote: "Saving a list lets Cyreva Desk cut a computer off automatically when an alert calls for it.",
    save: "Save the list",
    saving: "Saving…",
    saved: "The list was saved.",
    tooMany: "There are more than 32 entries. Remove some.",
    badLine: (n: number) => `Line ${n} is not a host name, an address or a network that can be used. Nothing was saved.`,
    tooLong: "The list is too long to save. Remove some entries.",
  },
} as const;

/** value from the API -> the words shown for it. */
export type Table = Readonly<Record<string, string>>;

export const ACTIONS: Table = {
  "device.isolate": "Cut this computer off from the network",
  "device.release": "Reconnect this computer to the network",
  "device.restart": "Restart this computer",
  "device.patch": "Install updates on this computer",
  "device.lock": "Lock this computer",
  "device.wipe": "Erase this computer completely",
  "account.revoke_sessions": "Sign this person out everywhere",
  "account.lock": "Lock this person's account",
  "account.unlock": "Unlock this person's account",
  "account.reset_password": "Reset this person's password",
  "account.disable_extended": "Disable this person's account for a long time",
  "account.delete": "Delete this person's account",
  "account.offboard_permanent": "Remove this person's access for good",
  "message.block_sender": "Block a sender of email",
  "message.quarantine": "Hold back an email",
  "clinic.change_policy": "Change the clinic's security rules",
  "data.delete": "Delete clinic data",
  "breach.notify_regulator": "Report a privacy breach to the regulator",
  "breach.notify_individuals": "Tell the people affected about a privacy breach",
};

/** What approving does and whether it can be undone. An action not listed here is treated as one that cannot be undone. */
export const CONSEQUENCES: Table = {
  "device.wipe":
    "Everything on this computer will be erased: programs, settings and any file that is not saved somewhere else. This cannot be undone.",
  "account.delete": "The account and what is stored in it will be deleted. This cannot be undone.",
  "account.offboard_permanent": "This person will lose all access for good. This cannot be undone.",
  "data.delete": "The data named in the settings will be deleted. This cannot be undone.",
  "breach.notify_regulator": "A report will be sent to the regulator. Once sent it cannot be taken back.",
  "breach.notify_individuals": "A notice will be sent to the people affected. Once sent it cannot be taken back.",
};
export const UNKNOWN_CONSEQUENCE = "This page does not know this kind of request. Treat it as something that cannot be undone, and ask Cyreva if you are unsure.";

export const TARGET_KINDS: Table = { device: "Computer", account: "Person", clinic: "Clinic", message: "Email" };

export const REQUESTERS: Table = {
  technician: "A Cyreva technician",
  manager: "A manager of your clinic",
  ai_operator: "The AI assistant",
  detection: "Cyreva Desk's automatic detection",
};

/**
 * What refusing a request means for its target, in the words of the action.
 * An action not listed gets the general sentence (S.waiting.refuseDefault).
 */
export const REFUSE_EFFECTS: Table = {
  "device.wipe": "The computer will not be erased. To erase it later, a new request is needed.",
  "account.delete": "The account will not be deleted. To delete it later, a new request is needed.",
  "account.offboard_permanent": "This person keeps their access. To remove it later, a new request is needed.",
  "data.delete": "No data will be deleted. To delete it later, a new request is needed.",
  "breach.notify_regulator": "The report is not approved. To have one approved later, a new request is needed.",
  "breach.notify_individuals": "The notice is not approved. To have one approved later, a new request is needed.",
};

/** Who set something, inside a sentence. */
export const SET_BY: Table = {
  technician: "a Cyreva technician",
  manager: "a manager of your clinic",
  ai_operator: "the AI assistant",
  detection: "Cyreva Desk's automatic detection",
};

/**
 * A request's status says where the request is, never who agreed to it:
 * "Approved" is said only where an approval is on record (the row's
 * `decision`).
 */
export const ACTION_STATUSES: Table = {
  pending_approval: "Waiting for your decision",
  dispatched: "Sent on",
  approved_not_run: "Not carried out: Cyreva Desk cannot do this yet",
  declined: "Refused by a manager; nothing was done",
  not_run: "Not carried out",
  cancelled: "Withdrawn before it was carried out",
  completed: "Carried out",
  failed: "It did not work",
};

export const COMMAND_STATUSES: Table = {
  queued: "Waiting for the computer to check in",
  sent: "Handed to the computer",
  delivered: "The computer has answered",
  cancelled: "Withdrawn",
};

/** The same, for a command that does not go to a computer (an account action goes to the Microsoft 365 connector). */
export const COMMAND_STATUSES_OTHER: Table = {
  queued: "Waiting to be carried out",
  sent: "Being carried out",
  delivered: "Answered",
  cancelled: "Withdrawn",
};

export const RESULT_STATUSES_OTHER: Table = {
  succeeded: "Done",
  failed: "It did not work",
  refused: "It was refused",
  simulated: "Practice run only; nothing was changed",
  cancelled: "Withdrawn before it was carried out",
};

export const RESULT_STATUSES: Table = {
  succeeded: "Done",
  failed: "It did not work",
  refused: "The computer refused",
  simulated: "Practice run only; nothing was changed",
  cancelled: "Withdrawn before it was carried out",
};

/**
 * What was DECIDED, never what happened: a decision to act is not yet an
 * action. What happened is said separately (RESULT_SO_FAR below).
 */
export const OUTCOMES: Table = {
  execute: "Cyreva Desk decided to act automatically",
  execute_pending_confirmation: "Decided to act; to be reviewed by a person",
  require_approval: "Decided that a manager must agree first",
  shadow: "Practice mode: decided only to record what it would have done",
  pause_and_escalate: "Decided to hold back and pass it to a person",
  deny: "Decided not to act: the rules or the safety settings do not allow it",
  joined: "Decided nothing new: an earlier alert is already being handled",
  not_requested: "Nothing was requested",
};

/** What has actually happened so far, in one sentence. The keys are outcome.ts's. */
export const RESULT_SO_FAR = {
  done: "Done. The computer reported that it carried this out.",
  doneOther: "Done. It was reported as carried out.",
  failed: "It did not work. The computer reported a failure.",
  failedOther: "It did not work.",
  refused: "Nothing was changed. The computer refused.",
  refusedOther: "Nothing was changed. It was refused.",
  practice: "Practice run only. Nothing was changed.",
  withdrawn: "Nothing was done. The request was withdrawn before it was carried out.",
  waitingManager: "Nothing has been done yet. The request is waiting for a manager's decision.",
  waitingComputer: "Nothing has been done yet. The request is waiting for the computer to check in.",
  waitingOther: "Nothing has been done yet. The request is waiting to be carried out.",
  handedOver: "Not known yet. The request was handed to the computer, which has not reported back.",
  handedOverOther: "Not known yet. The request is being carried out and no result has been reported.",
  declined: "Nothing was done. A manager refused the request.",
  cannotYet: "Nothing was done. Cyreva Desk cannot carry this out yet.",
  notRun: "Nothing was done.",
  practiceOnly: "Practice mode. Cyreva Desk only recorded what it would have done; nothing was changed.",
  heldBack: "Nothing was done automatically. It was passed to a person.",
  notAllowed: "Nothing was done.",
  joined: "Nothing new was done. An earlier alert is already being handled.",
  unknown: "Not known. This page does not recognise what was recorded.",
} as const;

export const SEVERITIES: Table = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };
export const SEVERITY_ADVICE: Table = {
  critical: "Act now. Call Cyreva if nobody has contacted you.",
  high: "Look at this today.",
  medium: "Look at this when you can this week.",
  low: "For your information. No action is needed.",
};

export const ALERT_STATUSES: Table = {
  open: "Open",
  responding: "Being handled",
  contained: "Contained",
  dismissed: "Dismissed",
  closed: "Closed",
};

export const ALERT_KINDS: Table = {
  "decoy.touched": "A decoy file was touched",
  "account.risky_signin": "A risky sign-in to an account",
  "account.impossible_travel": "Sign-ins from places too far apart",
  "account.inbox_rule": "A suspicious email rule was added",
  "account.app_consent": "An app was given access to an account",
};

export const ESCALATIONS: Table = {
  administrator_account: "it is an administrator's account",
  no_linked_user: "the account is not linked to a person at the clinic",
  account_removed: "the account is no longer there",
};

export const PLATFORMS: Table = { windows: "Windows", macos: "Mac", linux: "Linux", ios: "iPhone or iPad", android: "Android", other: "Other" };

/** The names the gateway keeps a fact under (knownFacts in services/gateway/server.go). */
export const FACT_NAMES: Table = {
  "agent.version": "Cyreva agent version",
  "os.platform": "Operating system",
  "os.arch": "Processor type",
  "os.version": "System version",
  "host.name": "Name it gives itself",
  "host.cpu_count": "Processors",
  "disk.encryption": "Disk encryption",
  "decoys.state": "Decoy files",
  "decoys.watched": "Decoy files watched",
  "decoys.dirs_unusable": "Folders where a decoy could not be placed",
  "decoys.staff_dirs": "Staff folders with a decoy",
};

export const TICKET_STATUSES: Table = {
  open: "Open",
  waiting_on_staff: "Waiting for your clinic",
  waiting_on_cyreva: "Waiting for Cyreva",
  resolved: "Resolved",
  closed: "Closed",
};
export const TICKET_PRIORITIES: Table = { low: "Low", normal: "Normal", high: "High", urgent: "Urgent" };
export const TICKET_CATEGORIES: Table = { it_support: "A computer or program problem", security: "A security worry", access: "Access or passwords", other: "Something else" };
export const TICKET_OPENED_VIA: Table = {
  agent: "from a clinic computer",
  manager: "by a manager",
  technician: "by a Cyreva technician",
  ai_operator: "by the AI assistant",
};
export const AUTHORS: Table = {
  staff: "Clinic staff",
  manager: "Clinic manager",
  technician: "Cyreva technician",
  ai_operator: "AI assistant",
  system: "Cyreva Desk",
};

export const ASSESSMENTS: Table = {
  likely_malicious: "Probably an attack",
  likely_benign: "Probably harmless",
  unclear: "Not clear",
};
export const NOT_ASSESSED: Table = {
  fallback_model_error: "The AI assistant could not be reached.",
  fallback_timeout: "The AI assistant took too long.",
  fallback_budget: "The AI assistant reached its limit for this alert.",
  fallback_refusals: "The AI assistant asked for things it is not allowed to do, so it was stopped.",
  fallback_no_result: "The AI assistant finished without writing an assessment.",
};
export const ABOUT: Table = { device: "A computer", account: "An account" };

export const MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"] as const;
