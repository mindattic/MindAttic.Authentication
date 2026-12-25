namespace MindAttic.Authentication.Services;

/// <summary>
/// The acceptance a host is asked about. <paramref name="ExistingUserId"/> is the signed-in account taking the invitation, which
/// may already be a member (the invitation then only changes its role); null when accepting creates a new account.
/// </summary>
public sealed record InvitationAcceptRequest(Guid OrganizationId, string Role, Guid? ExistingUserId);

/// <summary>The host's answer: <see cref="Allow"/>, or <see cref="Refuse"/> with the plain-text message the invitee will read.</summary>
public sealed record InvitationAcceptDecision
{
    private InvitationAcceptDecision(bool allowed, string? message) => (Allowed, Message) = (allowed, message);

    public bool Allowed { get; }
    public string? Message { get; }

    public static InvitationAcceptDecision Allow { get; } = new(true, null);
    /// <summary>
    /// Refuses, showing <paramref name="message"/> on the accept page (HTML-encoded, cut at 500 characters). A blank message shows
    /// the generic failure instead.
    /// </summary>
    public static InvitationAcceptDecision Refuse(string message) => new(false, message);
}

/// <summary>
/// Optional host hook (M.AUTH-T38): register an implementation to refuse an invitation being accepted, for example when the
/// organization's plan has no free seat. Without one, every valid acceptance goes ahead. It is asked only once the link and the
/// invitee's details have proven valid, and before anything is written, so a refusal creates no account or membership and leaves
/// the invitation open to try again. An exception also refuses, with the generic failure message.
/// <para>
/// <b>This is a check, not a lock.</b> Two people taking the last seat at the same moment can both be allowed here, so the host must
/// still enforce the limit when the membership is saved (a constraint, or a <c>SaveChanges</c> interceptor that throws
/// <c>DbUpdateException</c>). The one who loses that race sees the generic message, and their invitation stays open.
/// </para>
/// The gate must only read: it may share the request's <c>DbContext</c>, and changes it leaves tracked could be saved with the acceptance.
/// </summary>
public interface IInvitationAcceptGate
{
    Task<InvitationAcceptDecision> CheckAsync(InvitationAcceptRequest request, CancellationToken ct = default);
}
