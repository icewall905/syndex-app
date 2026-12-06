// The health worker already checked the exact target. Only propose a fixed
// template when its reported state matches the template's precondition.
function assessHealthDispatch(dispatch, now = Date.now()) {
  const evidence = dispatch.evidence;
  const check = evidence?.check;
  const current = evidence?.current;
  const instructions = dispatch.instructions;
  const defaultInstructions = 'Auto: this health check just alerted. Find the cause (verify on the host), and propose one fix plan if a change on a host would fix it.';
  if (instructions && instructions !== defaultInstructions) return { reason: 'custom_instructions' };
  if (!check || !current || !evidence.enabled || evidence.resolved_at || evidence.suppressed_by ||
      evidence.other_open !== 0 || evidence.other_unhealthy !== 0 || current.status !== 'down')
    return { reason: 'ambiguous_health_state' };
  const age = now - Date.parse(current.at);
  if (!Number.isFinite(age) || age < -10000 || age > Math.min(180, 2 * evidence.interval_s) * 1000)
    return { reason: 'stale_probe' };
  const unavailable = dep => {
    const age = now - Date.parse(dep.checked_at);
    return dep.status !== 'up' || dep.confidence !== 'verified' ||
      !Number.isFinite(age) || age < -10000 || age > 5 * 60000;
  };
  const hostingKnown = evidence.dependencies.some(dep =>
    dep.ci === 'server:' + check.host && ['hosted_on', 'runs_on'].includes(dep.kind));
  if (!hostingKnown || evidence.history.length || evidence.dependencies.length > 8 || evidence.dependencies.some(unavailable))
    return { reason: 'dependency_or_recurrence' };

  const name = evidence.kind === 'container' ? check.container : check.unit;
  let template;
  if (evidence.kind === 'container' && /^container exited \(exit code [1-9]\d*\) since /.test(current.detail)) {
    template = 'container_start:' + name;
  } else if (evidence.kind === 'systemd' && current.detail === name + ' failed (failed, result exit-code)') {
    template = 'unit_start:' + name;
  }
  if (!template || !name) return { reason: 'no_matching_template' };
  const summary = 'The health worker reported ' + current.detail + '. A single start can restore service if the target is still in that state.';
  const plan = templatePlan(template, { host: check.host, service: dispatch.title, issue: summary });
  if (!plan) return { reason: 'template_rejected' };
  plan.force_approval = plan.force_approval.replace(/Standard template:.*$/, 'Review the exact command before approving.');
  plan.manual_only = true;
  const report = {
    summary, fix_status: 'needs_fix', root_cause: 'The exact target is stopped. The reason for the failure is unconfirmed.',
    checks: [evidence.check_id + ' at ' + current.at + ': ' + current.detail],
    recommendations: [],
  };
  return { reason: 'matched_template', report, plan };
}
