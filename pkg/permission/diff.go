// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package permission

import (
	"context"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/hashicorp/nomad/api"
)

// What a prompt shows of a job change. Val approves an ordinary prompt from a
// one-line summary, so the reason says whether the call creates or replaces the
// job, and what it changes in the settings that decide what runs and with what
// access: images, commands, environment, templates, volumes, drivers, networks,
// privileges and counts. It never shows an environment value, a template's
// content or a metadata value, which can hold secrets.
const (
	// maxChanges bounds the summary, so the reason stays within the protocol's
	// 2,000 characters with the sentence before it.
	maxChanges = 1200
	// maxValue bounds one value, such as an image or a command.
	maxValue = 120
	// maxOther bounds the names of the other settings a change touches.
	maxOther = 12
)

// Nomad's diff types.
const (
	diffAdded   = "Added"
	diffDeleted = "Deleted"
	diffEdited  = "Edited"
	diffNone    = "None"
)

// planChange plans job with the read token and returns Nomad's diff against
// the job it would replace. Nomad computes the diff itself, so the prompt shows
// what Nomad will do, not what the check guesses.
func (c *Checker) planChange(ctx context.Context, job *api.Job, namespace string, in input) (*api.JobDiff, error) {
	q := (&api.WriteOptions{
		Namespace: namespace,
		Region:    c.p.ResolveRegion(context.Background(), in.req.GetString("region", "")),
	}).WithContext(ctx)
	resp, _, err := c.nomad.Jobs().PlanOpts(job, &api.PlanOptions{Diff: true}, q)
	if err != nil {
		return nil, err
	}
	if resp == nil || resp.Diff == nil {
		return nil, fmt.Errorf("Nomad's plan returned no diff")
	}
	return resp.Diff, nil
}

// describePlan sets the action and the summary of a call that submits job:
// run_job, edit_job and revert_job_version. created, replaced and unchanged
// are the action for each kind of plan, with %q for the job's ID. When Nomad
// cannot plan the job, the action keeps the assessor's wording, and the
// summary says why it shows no change.
func (c *Checker) describePlan(ctx context.Context, a *assessment, in input, job *api.Job, created, replaced, unchanged string) {
	diff, err := c.planChange(ctx, job, a.namespace, in)
	if err != nil {
		a.changes = "The check could not plan the change with Nomad, so it cannot show what changes: " +
			c.p.Redactor().Error(err) + "."
		return
	}
	id := deref(job.ID)
	switch diff.Type {
	case diffAdded:
		a.action = fmt.Sprintf(created, id)
		a.changes = sentence("It runs: ", describeDiff(diff))
	case diffNone:
		a.action = fmt.Sprintf(unchanged, id)
		a.changes = "Nothing in the job changes."
	default:
		a.action = fmt.Sprintf(replaced, id)
		a.changes = sentence("Changes: ", describeDiff(diff))
	}
}

// sentence puts a summary after its lead, or says nothing for an empty one.
func sentence(lead, body string) string {
	if body == "" {
		return ""
	}
	return lead + body + "."
}

// describeDiff summarises Nomad's diff of a job, group by group and task by
// task. An edited job lists only what changes, and names the other settings it
// changes without their values. A created job lists what it runs.
func describeDiff(d *api.JobDiff) string {
	created := d.Type == diffAdded
	var parts, other []string
	if !created {
		other = append(other, changedNames("", d.Fields, d.Objects)...)
	}
	for _, g := range d.TaskGroups {
		if g != nil {
			parts = append(parts, describeGroup(g, created, &other)...)
		}
	}
	body := strings.Join(parts, "; ")
	if names := otherList(other); names != "" {
		if body != "" {
			body += ". "
		}
		body += "Other changed settings: " + names
	}
	return bounded(body, maxChanges)
}

func describeGroup(g *api.TaskGroupDiff, parentCreated bool, other *[]string) []string {
	label := fmt.Sprintf("group %q", g.Name)
	if g.Type == diffDeleted {
		return []string{label + " removed"}
	}
	created := parentCreated || g.Type == diffAdded
	var items []string
	for _, f := range g.Fields {
		if f != nil && f.Name == "Count" {
			items = appendScalar(items, "count", f, created, false)
		}
	}
	if mode := networkChange(g.Objects, created); mode != "" {
		items = append(items, mode)
	}
	for _, o := range g.Objects {
		if o != nil && o.Name == "Volume" {
			if s := volumeChange(o, created); s != "" {
				items = append(items, s)
			}
		}
	}
	if !created {
		for _, name := range changedNames("", g.Fields, g.Objects) {
			if name != "Count" && name != "Network" && name != "Volume" {
				*other = append(*other, fmt.Sprintf("group %s: %s", g.Name, name))
			}
		}
	}

	var out []string
	if len(items) > 0 {
		out = append(out, owner(label, created && !parentCreated)+strings.Join(items, ", "))
	} else if created && !parentCreated {
		out = append(out, label+" added")
	}
	for _, t := range g.Tasks {
		if t != nil {
			if s := describeTask(g.Name, t, created, other); s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// owner is the lead of one group's or task's items. A group or task that an
// edit adds says so.
func owner(label string, added bool) string {
	if added {
		return "adds " + label + ": "
	}
	return label + ": "
}

func describeTask(group string, t *api.TaskDiff, parentCreated bool, other *[]string) string {
	label := fmt.Sprintf("task %q", group+"."+t.Name)
	if t.Type == diffDeleted {
		return label + " removed"
	}
	created := parentCreated || t.Type == diffAdded
	var items []string
	var env envKeys
	for _, f := range t.Fields {
		switch {
		case f == nil:
		case f.Name == "Driver":
			items = appendScalar(items, "driver", f, created, false)
		case strings.HasPrefix(f.Name, "Env[") && strings.HasSuffix(f.Name, "]"):
			env.add(f)
		case !created && f.Type != diffNone:
			*other = append(*other, fmt.Sprintf("task %s.%s: %s", group, t.Name, f.Name))
		}
	}
	for _, o := range t.Objects {
		if o == nil {
			continue
		}
		switch o.Name {
		case "Config":
			items = append(items, configChanges(o, created, func(name string) {
				*other = append(*other, fmt.Sprintf("task %s.%s: Config.%s", group, t.Name, name))
			})...)
		case "Template":
			if s := templateChange(o, created); s != "" {
				items = append(items, s)
			}
		case "VolumeMount":
			if s := mountChange(o, created); s != "" {
				items = append(items, s)
			}
		default:
			if !created && o.Type != diffNone {
				*other = append(*other, fmt.Sprintf("task %s.%s: %s", group, t.Name, o.Name))
			}
		}
	}
	if s := env.describe(created); s != "" {
		items = append(items, s)
	}
	if len(items) == 0 {
		if created && !parentCreated {
			return label + " added"
		}
		return ""
	}
	return owner(label, created && !parentCreated) + strings.Join(items, ", ")
}

// configChanges reads a task's driver configuration. The keys that decide what
// runs and with what access are shown with their values. Any other key that
// changes is reported by name only, through other.
func configChanges(o *api.ObjectDiff, created bool, other func(string)) []string {
	var items []string
	lists := map[string]*listChange{}
	for _, f := range o.Fields {
		if f == nil {
			continue
		}
		key, indexed := listKey(f.Name)
		switch {
		case indexed && shownLists[key]:
			if lists[key] == nil {
				lists[key] = &listChange{}
			}
			lists[key].add(f)
		case !indexed && shownScalars[key]:
			items = appendScalar(items, key, f, created, key != "privileged")
		case !created && f.Type != diffNone:
			other(key)
		}
	}
	for _, key := range listOrder {
		if l := lists[key]; l != nil {
			if s := l.describe(key, created); s != "" {
				items = append(items, s)
			}
		}
	}
	for _, sub := range o.Objects {
		if sub != nil && !created && sub.Type != diffNone {
			other(sub.Name)
		}
	}
	return items
}

// The driver settings a prompt shows with their values. Docker and Podman name
// them so; exec and raw_exec use command and args.
var (
	shownScalars = map[string]bool{"image": true, "command": true, "privileged": true, "network_mode": true}
	shownLists   = map[string]bool{"entrypoint": true, "args": true, "cap_add": true, "volumes": true}
	listOrder    = []string{"entrypoint", "args", "cap_add", "volumes"}
)

var indexedName = regexp.MustCompile(`^(.*)\[(\d+)\]$`)

// listKey splits a flattened list element such as args[2] into its key.
func listKey(name string) (string, bool) {
	if m := indexedName.FindStringSubmatch(name); m != nil {
		return m[1], true
	}
	return name, false
}

// listChange rebuilds a list before and after a change from its flattened
// elements, which a contextual diff lists with their positions.
type listChange struct {
	old, new map[int]string
}

func (l *listChange) add(f *api.FieldDiff) {
	if l.old == nil {
		l.old, l.new = map[int]string{}, map[int]string{}
	}
	m := indexedName.FindStringSubmatch(f.Name)
	i, _ := strconv.Atoi(m[2])
	switch f.Type {
	case diffAdded:
		l.new[i] = f.New
	case diffDeleted:
		l.old[i] = f.Old
	case diffEdited:
		l.old[i], l.new[i] = f.Old, f.New
	default:
		l.old[i], l.new[i] = f.New, f.New
	}
}

func (l *listChange) describe(key string, created bool) string {
	before, after := ordered(l.old), ordered(l.new)
	if created {
		if len(after) == 0 {
			return ""
		}
		return key + " " + quoteList(after)
	}
	if quoteList(before) == quoteList(after) {
		return ""
	}
	return key + " " + quoteList(before) + " → " + quoteList(after)
}

func ordered(m map[int]string) []string {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, m[k])
	}
	return out
}

func quoteList(items []string) string {
	quoted := make([]string, len(items))
	for i, s := range items {
		quoted[i] = quote(s)
	}
	return bounded("["+strings.Join(quoted, " ")+"]", 2*maxValue)
}

// appendScalar adds one setting: its value for a created job, and its old and
// new values for a change. quoted puts the values in quotes, for strings that
// can hold spaces.
func appendScalar(items []string, name string, f *api.FieldDiff, created, quoted bool) []string {
	show := func(v string) string {
		if v == "" {
			return "unset"
		}
		if quoted {
			return quote(v)
		}
		return bounded(v, maxValue)
	}
	switch {
	case created && f.Type != diffDeleted:
		return append(items, name+" "+show(f.New))
	case created:
		return items
	case f.Type == diffNone:
		return items
	}
	return append(items, name+" "+show(f.Old)+" → "+show(f.New))
}

func quote(v string) string {
	return strconv.Quote(bounded(v, maxValue))
}

// networkChange compares a group's network modes before and after. Nomad
// lists a changed network as one deleted and one added object.
func networkChange(objects []*api.ObjectDiff, created bool) string {
	var before, after []string
	for _, o := range objects {
		if o == nil || o.Name != "Network" {
			continue
		}
		for _, f := range o.Fields {
			if f == nil || f.Name != "Mode" {
				continue
			}
			switch o.Type {
			case diffAdded:
				after = append(after, f.New)
			case diffDeleted:
				before = append(before, f.Old)
			default:
				before = append(before, orNew(f.Old, f))
				after = append(after, f.New)
			}
		}
	}
	join := func(modes []string) string {
		if len(modes) == 0 {
			return "unset"
		}
		for i, m := range modes {
			if m == "" {
				modes[i] = "host"
			}
		}
		return strings.Join(modes, "+")
	}
	if created {
		if len(after) == 0 {
			return ""
		}
		return "network mode " + join(after)
	}
	if b, a := join(before), join(after); b != a {
		return "network mode " + b + " → " + a
	}
	return ""
}

// orNew is a field's old value, which a contextual diff leaves empty for a
// field that did not change.
func orNew(old string, f *api.FieldDiff) string {
	if f.Type == diffNone {
		return f.New
	}
	return old
}

func volumeChange(o *api.ObjectDiff, created bool) string {
	name := fieldValue(o, "Name")
	switch {
	case created && o.Type != diffDeleted:
		return fmt.Sprintf("volume %q (%s %s)", name, fieldValue(o, "Type"), fieldValue(o, "Source"))
	case o.Type == diffAdded:
		return fmt.Sprintf("volume %q added (%s %s)", name, fieldValue(o, "Type"), fieldValue(o, "Source"))
	case o.Type == diffDeleted:
		return fmt.Sprintf("volume %q removed", name)
	case changed(o):
		return fmt.Sprintf("volume %q changed", name)
	}
	return ""
}

func templateChange(o *api.ObjectDiff, created bool) string {
	dest := fieldValue(o, "DestPath")
	switch {
	case created && o.Type != diffDeleted:
		return "template " + quote(dest)
	case o.Type == diffAdded:
		return "template " + quote(dest) + " added"
	case o.Type == diffDeleted:
		return "template " + quote(dest) + " removed"
	case changed(o):
		return "template " + quote(dest) + " changed"
	}
	return ""
}

func mountChange(o *api.ObjectDiff, created bool) string {
	vol, dest := fieldValue(o, "Volume"), fieldValue(o, "Destination")
	switch {
	case created && o.Type != diffDeleted:
		return fmt.Sprintf("mounts volume %q at %s", vol, quote(dest))
	case o.Type == diffAdded:
		return fmt.Sprintf("mount of volume %q at %s added", vol, quote(dest))
	case o.Type == diffDeleted:
		return fmt.Sprintf("mount of volume %q at %s removed", vol, quote(dest))
	case changed(o):
		return fmt.Sprintf("mount of volume %q at %s changed", vol, quote(dest))
	}
	return ""
}

// fieldValue is a field's value after the change, or before it when the
// change removes the field.
func fieldValue(o *api.ObjectDiff, name string) string {
	for _, f := range o.Fields {
		if f != nil && f.Name == name {
			if f.New != "" {
				return bounded(f.New, maxValue)
			}
			return bounded(f.Old, maxValue)
		}
	}
	return ""
}

// changed reports whether an object or anything inside it changes.
func changed(o *api.ObjectDiff) bool {
	if o.Type != diffNone && o.Type != diffEdited {
		return true
	}
	for _, f := range o.Fields {
		if f != nil && f.Type != diffNone {
			return true
		}
	}
	for _, sub := range o.Objects {
		if sub != nil && changed(sub) {
			return true
		}
	}
	return false
}

// envKeys collects the names of the environment variables a change touches.
// A value never leaves this type.
type envKeys struct {
	added, removed, edited, all []string
}

func (e *envKeys) add(f *api.FieldDiff) {
	key := strings.TrimSuffix(strings.TrimPrefix(f.Name, "Env["), "]")
	switch f.Type {
	case diffAdded:
		e.added = append(e.added, key)
	case diffDeleted:
		e.removed = append(e.removed, key)
	case diffEdited:
		e.edited = append(e.edited, key)
	}
	if f.Type != diffDeleted {
		e.all = append(e.all, key)
	}
}

func (e *envKeys) describe(created bool) string {
	if created {
		if len(e.all) == 0 {
			return ""
		}
		return "env keys " + names(e.all)
	}
	var parts []string
	if len(e.added) > 0 {
		parts = append(parts, "env keys added "+names(e.added))
	}
	if len(e.removed) > 0 {
		parts = append(parts, "env keys removed "+names(e.removed))
	}
	if len(e.edited) > 0 {
		parts = append(parts, "env values changed for "+names(e.edited))
	}
	return strings.Join(parts, ", ")
}

func names(keys []string) string {
	sorted := append([]string(nil), keys...)
	sort.Strings(sorted)
	return bounded(strings.Join(sorted, " "), 2*maxValue)
}

// changedNames lists the fields and objects that change at one level, by name.
func changedNames(prefix string, fields []*api.FieldDiff, objects []*api.ObjectDiff) []string {
	var out []string
	for _, f := range fields {
		if f != nil && f.Type != diffNone {
			key, _ := listKey(f.Name)
			if i := strings.Index(key, "["); i > 0 {
				key = key[:i]
			}
			out = append(out, prefix+key)
		}
	}
	for _, o := range objects {
		if o != nil && changed(o) {
			out = append(out, prefix+o.Name)
		}
	}
	return out
}

// otherList names the other settings that change, each once, at most maxOther.
func otherList(all []string) string {
	seen := map[string]bool{}
	var unique []string
	for _, s := range all {
		if !seen[s] {
			seen[s] = true
			unique = append(unique, s)
		}
	}
	if len(unique) == 0 {
		return ""
	}
	if len(unique) > maxOther {
		return strings.Join(unique[:maxOther], ", ") + fmt.Sprintf(" and %d more", len(unique)-maxOther)
	}
	return strings.Join(unique, ", ")
}

// describeDispatch summarises what a dispatch starts. A dispatch creates a new
// child job from a parameterized one and replaces nothing, so there is no diff:
// the summary says what the child runs, and which metadata keys and how many
// payload bytes the call gives it, never their content.
func describeDispatch(job *api.Job, metaKeys []string, payload int) string {
	var parts []string
	for _, g := range job.TaskGroups {
		if g == nil {
			continue
		}
		var items []string
		if g.Count != nil {
			items = append(items, fmt.Sprintf("count %d", *g.Count))
		}
		for _, n := range g.Networks {
			if n != nil {
				mode := n.Mode
				if mode == "" {
					mode = "host"
				}
				items = append(items, "network mode "+mode)
			}
		}
		for _, name := range sortedKeys(g.Volumes) {
			v := g.Volumes[name]
			items = append(items, fmt.Sprintf("volume %q (%s %s)", name, v.Type, bounded(v.Source, maxValue)))
		}
		if len(items) > 0 {
			parts = append(parts, fmt.Sprintf("group %q: ", deref(g.Name))+strings.Join(items, ", "))
		}
		for _, t := range g.Tasks {
			if t != nil {
				parts = append(parts, describeTaskSpec(deref(g.Name), t))
			}
		}
	}
	body := bounded(strings.Join(parts, "; "), maxChanges)
	extra := "The call gives it no metadata"
	if len(metaKeys) > 0 {
		extra = "The call sets the metadata keys " + names(metaKeys)
	}
	if payload > 0 {
		extra += fmt.Sprintf(" and a payload of %d bytes", payload)
	}
	return sentence("It runs: ", body) + " " + extra + "."
}

func describeTaskSpec(group string, t *api.Task) string {
	items := []string{"driver " + t.Driver}
	for _, key := range []string{"image", "command", "privileged", "network_mode"} {
		if v, ok := t.Config[key]; ok {
			items = append(items, key+" "+configValue(v))
		}
	}
	for _, key := range listOrder {
		if v, ok := t.Config[key].([]any); ok && len(v) > 0 {
			items = append(items, key+" "+configValue(v))
		}
	}
	if len(t.Env) > 0 {
		items = append(items, "env keys "+names(sortedKeys(t.Env)))
	}
	for _, tpl := range t.Templates {
		if tpl != nil {
			items = append(items, "template "+quote(deref(tpl.DestPath)))
		}
	}
	for _, m := range t.VolumeMounts {
		if m != nil {
			items = append(items, fmt.Sprintf("mounts volume %q at %s", deref(m.Volume), quote(deref(m.Destination))))
		}
	}
	return fmt.Sprintf("task %q: ", group+"."+t.Name) + strings.Join(items, ", ")
}

func configValue(v any) string {
	switch x := v.(type) {
	case string:
		return quote(x)
	case []any:
		items := make([]string, len(x))
		for i, e := range x {
			items[i] = fmt.Sprint(e)
		}
		return quoteList(items)
	}
	return bounded(fmt.Sprint(v), maxValue)
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// bounded cuts s to at most n UTF-16 units, at the last separator that fits,
// and says that it did.
func bounded(s string, n int) string {
	if len(utf16.Encode([]rune(s))) <= n {
		return s
	}
	const more = " (and more)"
	cut := clip(s, n-len(more)+3)
	cut = strings.TrimSuffix(cut, "...")
	if i := strings.LastIndexAny(cut, ";,"); i > len(cut)/2 {
		cut = cut[:i]
	}
	return cut + more
}
