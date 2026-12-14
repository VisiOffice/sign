package pdfrepair

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"math"
	"sort"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

type workingObj struct {
	num    int
	gen    int
	value  types.Object
	stream bool
	raw    string
	offset int
	order  int
}

type snapshot struct {
	version  string
	objs     map[int]*workingObj
	trailers []recoveredTrailer
	issues   []string
	actions  []string
}

var refListKeys = map[string]bool{
	"Kids":     true,
	"Annots":   true,
	"Fields":   true,
	"Contents": true,
	"B":        true,
	"Threads":  true,
	"OCGs":     true,
	"Order":    true,
}

var infoDictKeys = map[string]bool{
	"Title":        true,
	"Author":       true,
	"Subject":      true,
	"Keywords":     true,
	"Creator":      true,
	"Producer":     true,
	"CreationDate": true,
	"ModDate":      true,
}

func cloneObject(v types.Object, depth int) types.Object {
	if v == nil || depth > maxNestDepth {
		return nil
	}
	switch v := v.(type) {
	case types.Dict:
		out := make(types.Dict, len(v))
		for k, item := range v {
			out[k] = cloneObject(item, depth+1)
		}
		return out
	case types.Array:
		out := make(types.Array, len(v))
		for i, item := range v {
			out[i] = cloneObject(item, depth+1)
		}
		return out
	default:
		return v.Clone()
	}
}

func buildSnapshot(sp *scannedPDF, maxOffset int) *snapshot {
	snap := &snapshot{
		version: sp.version,
		objs:    make(map[int]*workingObj),
	}

	// Collect objects up to maxOffset in deterministic (offset, order) sequence.
	filtered := make([]recoveredObj, 0, len(sp.objects))
	for _, o := range sp.objects {
		if maxOffset >= 0 && o.offset > maxOffset {
			continue
		}
		filtered = append(filtered, o)
	}
	sort.Slice(filtered, func(i, j int) bool {
		if filtered[i].offset != filtered[j].offset {
			return filtered[i].offset < filtered[j].offset
		}
		return filtered[i].order < filtered[j].order
	})

	prevOffsetByNum := make(map[int]int)
	for _, o := range filtered {
		// Skip structural container objects that are replaced by our clean
		// single-revision xref table.
		if d, ok := o.value.(types.Dict); ok {
			if t, ok := d["Type"].(types.Name); ok && (t == "XRef" || t == "ObjStm") {
				continue
			}
			// Skip linearization parameter dictionaries (valid only in linearized layout).
			if d["Linearized"] != nil && d["Type"] == nil {
				continue
			}
		}
		if prevOff, exists := prevOffsetByNum[o.num]; exists {
			// Check whether an %%EOF occurred between prevOff and o.offset.
			// If not, the same object number was duplicated within one revision.
			if !hasEOFBetween(sp.eofOffsets, prevOff, o.offset) {
				addUnique(&snap.issues, fmt.Sprintf("duplicate object %d definition in body", o.num))
				addUnique(&snap.actions, fmt.Sprintf("kept latest complete definition of duplicated object %d", o.num))
			}
		}
		prevOffsetByNum[o.num] = o.offset
		snap.objs[o.num] = &workingObj{
			num:    o.num,
			gen:    o.gen,
			value:  cloneObject(o.value, 0),
			stream: o.stream,
			raw:    o.raw,
			offset: o.offset,
			order:  o.order,
		}
		if o.lengthFixed {
			addUnique(&snap.actions, fmt.Sprintf("corrected stream /Length on object %d", o.num))
		}
	}

	for _, tr := range sp.trailers {
		if maxOffset >= 0 && tr.offset > maxOffset {
			continue
		}
		snap.trailers = append(snap.trailers, tr)
	}
	sort.Slice(snap.trailers, func(i, j int) bool {
		return snap.trailers[i].offset < snap.trailers[j].offset
	})

	return snap
}

func hasEOFBetween(eofs []int, a, b int) bool {
	for _, off := range eofs {
		if off > a && off < b {
			return true
		}
	}
	return false
}

func (s *snapshot) resolve(v types.Object) types.Object {
	for range maxNestDepth {
		r, ok := v.(types.IndirectRef)
		if !ok {
			return v
		}
		o, exists := s.objs[int(r.ObjectNumber)]
		if !exists || o.stream {
			return nil
		}
		v = o.value
	}
	return nil
}

func (s *snapshot) resolveDict(v types.Object) types.Dict {
	d, _ := s.resolve(v).(types.Dict)
	return d
}

func (s *snapshot) resolveArray(v types.Object) types.Array {
	a, _ := s.resolve(v).(types.Array)
	return a
}

func (s *snapshot) findRootAndTrailer() (rootNum int, infoNum int, trailerID types.Array, ok bool) {
	// Merge trailer hints from oldest to newest, keeping the newest valid /Root.
	for _, tr := range s.trailers {
		if ref, isRef := tr.dict["Root"].(types.IndirectRef); isRef {
			num := int(ref.ObjectNumber)
			if o, exists := s.objs[num]; exists && !o.stream {
				if d, isDict := o.value.(types.Dict); isDict && (d["Type"] == types.Name("Catalog") || d["Pages"] != nil) {
					rootNum = num
				}
			}
		}
		if ref, isRef := tr.dict["Info"].(types.IndirectRef); isRef {
			num := int(ref.ObjectNumber)
			if o, exists := s.objs[num]; exists && !o.stream {
				if _, isDict := o.value.(types.Dict); isDict {
					infoNum = num
				}
			}
		}
		if idArr, isArr := tr.dict["ID"].(types.Array); isArr && len(idArr) == 2 {
			if isValidIDElement(idArr[0]) && isValidIDElement(idArr[1]) {
				trailerID = idArr
			}
		}
	}

	if rootNum == 0 {
		// No valid trailer /Root: search recovered objects for a /Type /Catalog.
		nums := make([]int, 0, len(s.objs))
		for n := range s.objs {
			nums = append(nums, n)
		}
		sort.Ints(nums)
		bestOff := -1
		for _, n := range nums {
			o := s.objs[n]
			if o.stream {
				continue
			}
			d, isDict := o.value.(types.Dict)
			if !isDict || d["Type"] != types.Name("Catalog") {
				continue
			}
			if rootNum == 0 || o.offset > bestOff {
				rootNum = n
				bestOff = o.offset
			}
		}
		if rootNum != 0 {
			addUnique(&s.actions, "recovered document catalog without a valid trailer")
		}
	}

	if rootNum == 0 {
		return 0, 0, nil, false
	}
	return rootNum, infoNum, trailerID, true
}

func isValidIDElement(v types.Object) bool {
	switch v.(type) {
	case types.HexLiteral, types.StringLiteral:
		return true
	}
	return false
}

type repairPageAttrs struct {
	media, crop, rotate, resources types.Object
}

func (s *snapshot) checkBox(o types.Object) ([4]float64, bool) {
	var r [4]float64
	a := s.resolveArray(o)
	if len(a) != 4 {
		return r, false
	}
	for i, item := range a {
		v := s.resolve(item)
		switch n := v.(type) {
		case types.Integer:
			r[i] = float64(n)
		case types.Float:
			r[i] = float64(n)
		default:
			return r, false
		}
		if math.IsNaN(r[i]) || math.IsInf(r[i], 0) {
			return r, false
		}
	}
	if r[0] > r[2] {
		r[0], r[2] = r[2], r[0]
	}
	if r[1] > r[3] {
		r[1], r[3] = r[3], r[1]
	}
	if r[0] >= r[2] || r[1] >= r[3] || math.IsInf((r[2]-r[0])+(r[3]-r[1]), 0) {
		return r, false
	}
	return r, true
}

func (s *snapshot) repairPageTree(rootNum int) (int, bool) {
	rootObj, exists := s.objs[rootNum]
	if !exists || rootObj.stream {
		return 0, false
	}
	rootDict, ok := rootObj.value.(types.Dict)
	if !ok {
		return 0, false
	}
	rootDict["Type"] = types.Name("Catalog")

	seen := map[int]bool{}
	var walk func(objNum int, parentNum int, a repairPageAttrs, depth int) (int, bool)
	walk = func(objNum int, parentNum int, a repairPageAttrs, depth int) (int, bool) {
		if depth > maxNestDepth || seen[objNum] {
			return 0, false
		}
		o, exists := s.objs[objNum]
		if !exists || o.stream {
			return 0, false
		}
		d, ok := o.value.(types.Dict)
		if !ok {
			return 0, false
		}
		seen[objNum] = true

		if d["MediaBox"] != nil {
			a.media = d["MediaBox"]
		}
		if d["CropBox"] != nil {
			a.crop = d["CropBox"]
		}
		if d["Rotate"] != nil {
			a.rotate = d["Rotate"]
		}
		if d["Resources"] != nil {
			a.resources = d["Resources"]
		}

		nodeType, _ := d["Type"].(types.Name)
		if nodeType == "" && d["Kids"] != nil {
			nodeType = "Pages"
			d["Type"] = types.Name("Pages")
		}

		switch nodeType {
		case "Pages":
			kids := s.resolveArray(d["Kids"])
			if kids == nil {
				return 0, false
			}
			validKids := make(types.Array, 0, len(kids))
			total := 0
			for _, kid := range kids {
				kr, isRef := kid.(types.IndirectRef)
				if !isRef {
					addUnique(&s.actions, "removed invalid entry from page tree /Kids")
					continue
				}
				n, valid := walk(int(kr.ObjectNumber), objNum, a, depth+1)
				if !valid || n == 0 {
					addUnique(&s.actions, fmt.Sprintf("removed missing or invalid page tree entry %d", kr.ObjectNumber))
					continue
				}
				validKids = append(validKids, makeRef(int(kr.ObjectNumber), 0))
				total += n
			}
			if total == 0 {
				return 0, false
			}
			d["Kids"] = validKids
			if prevCount, ok := s.resolve(d["Count"]).(types.Integer); !ok || int(prevCount) != total {
				addUnique(&s.actions, "recalculated page tree /Count")
			}
			d["Count"] = types.Integer(total)
			if parentNum == 0 {
				delete(d, "Parent")
			} else {
				d["Parent"] = makeRef(parentNum, 0)
			}
			return total, true

		case "Page":
			if parentNum == 0 {
				return 0, false
			}
			if _, ok := s.checkBox(a.media); !ok {
				return 0, false
			}
			if d["CropBox"] != nil {
				if _, ok := s.checkBox(d["CropBox"]); !ok {
					delete(d, "CropBox")
					addUnique(&s.actions, fmt.Sprintf("removed invalid /CropBox on page object %d", objNum))
				}
			}
			if d["Rotate"] != nil {
				v := s.resolve(d["Rotate"])
				n, ok := v.(types.Integer)
				if !ok || ((int(n)%360+360)%360)%90 != 0 {
					delete(d, "Rotate")
					addUnique(&s.actions, fmt.Sprintf("removed invalid /Rotate on page object %d", objNum))
				}
			}
			if d["Resources"] != nil {
				if s.resolveDict(d["Resources"]) == nil {
					delete(d, "Resources")
					addUnique(&s.actions, fmt.Sprintf("removed missing /Resources reference on page object %d", objNum))
				}
			}
			s.cleanPageContents(d, objNum)
			s.cleanPageAnnots(d, objNum)
			d["Parent"] = makeRef(parentNum, 0)
			return 1, true

		default:
			return 0, false
		}
	}

	if pagesRef, ok := rootDict["Pages"].(types.IndirectRef); ok {
		if count, valid := walk(int(pagesRef.ObjectNumber), 0, repairPageAttrs{}, 0); valid && count > 0 {
			return count, true
		}
	}

	// Fallback: if /Pages was missing or broken, try rebuilding a /Pages tree
	// from any intact /Type /Page objects present in the snapshot.
	return s.rebuildPagesFromOrphans(rootDict)
}

func (s *snapshot) rebuildPagesFromOrphans(rootDict types.Dict) (int, bool) {
	nums := make([]int, 0, len(s.objs))
	for n := range s.objs {
		nums = append(nums, n)
	}
	sort.Ints(nums)

	maxNum := 0
	for _, n := range nums {
		if n > maxNum {
			maxNum = n
		}
	}
	newPagesNum := maxNum + 1
	kids := types.Array{}

	for _, n := range nums {
		o := s.objs[n]
		if o.stream {
			continue
		}
		d, ok := o.value.(types.Dict)
		if !ok || d["Type"] != types.Name("Page") {
			continue
		}
		// Recover inherited MediaBox / Resources from parent chain if present.
		media := d["MediaBox"]
		resources := d["Resources"]
		if media == nil || resources == nil {
			parent := d["Parent"]
			visited := map[int]bool{n: true}
			for range maxNestDepth {
				pr, ok := parent.(types.IndirectRef)
				if !ok || visited[int(pr.ObjectNumber)] {
					break
				}
				visited[int(pr.ObjectNumber)] = true
				pd := s.resolveDict(pr)
				if pd == nil {
					break
				}
				if media == nil && pd["MediaBox"] != nil {
					media = cloneObject(pd["MediaBox"], 0)
				}
				if resources == nil && pd["Resources"] != nil {
					resources = cloneObject(pd["Resources"], 0)
				}
				parent = pd["Parent"]
			}
		}
		if _, ok := s.checkBox(media); !ok {
			continue
		}
		if d["MediaBox"] == nil {
			d["MediaBox"] = media
		}
		if d["Resources"] == nil && resources != nil && s.resolveDict(resources) != nil {
			d["Resources"] = resources
		}
		if d["CropBox"] != nil {
			if _, ok := s.checkBox(d["CropBox"]); !ok {
				delete(d, "CropBox")
			}
		}
		if d["Rotate"] != nil {
			v := s.resolve(d["Rotate"])
			rot, ok := v.(types.Integer)
			if !ok || ((int(rot)%360+360)%360)%90 != 0 {
				delete(d, "Rotate")
			}
		}
		s.cleanPageContents(d, n)
		s.cleanPageAnnots(d, n)
		d["Parent"] = makeRef(newPagesNum, 0)
		kids = append(kids, makeRef(n, 0))
	}

	if len(kids) == 0 {
		return 0, false
	}
	s.objs[newPagesNum] = &workingObj{
		num: newPagesNum,
		gen: 0,
		value: types.Dict{
			"Type":  types.Name("Pages"),
			"Kids":  kids,
			"Count": types.Integer(len(kids)),
		},
	}
	rootDict["Pages"] = makeRef(newPagesNum, 0)
	addUnique(&s.actions, "rebuilt missing page tree from recovered pages")
	return len(kids), true
}

func (s *snapshot) cleanPageContents(pageDict types.Dict, pageNum int) {
	c := pageDict["Contents"]
	if c == nil {
		return
	}
	if r, ok := c.(types.IndirectRef); ok {
		o, exists := s.objs[int(r.ObjectNumber)]
		if !exists {
			delete(pageDict, "Contents")
			addUnique(&s.actions, fmt.Sprintf("removed dangling /Contents reference to missing object %d", r.ObjectNumber))
			return
		}
		if o.stream {
			pageDict["Contents"] = makeRef(int(r.ObjectNumber), 0)
			return
		}
		// Indirect array of content streams.
		arr, ok := o.value.(types.Array)
		if !ok {
			delete(pageDict, "Contents")
			addUnique(&s.actions, fmt.Sprintf("removed invalid /Contents on page object %d", pageNum))
			return
		}
		filtered, removed := s.filterStreamRefs(arr)
		if removed {
			addUnique(&s.actions, fmt.Sprintf("removed missing content stream reference on page object %d", pageNum))
		}
		if len(filtered) == 0 {
			delete(pageDict, "Contents")
		} else {
			o.value = filtered
		}
		return
	}
	if arr, ok := c.(types.Array); ok {
		filtered, removed := s.filterStreamRefs(arr)
		if removed {
			addUnique(&s.actions, fmt.Sprintf("removed missing content stream reference on page object %d", pageNum))
		}
		if len(filtered) == 0 {
			delete(pageDict, "Contents")
		} else {
			pageDict["Contents"] = filtered
		}
		return
	}
	delete(pageDict, "Contents")
	addUnique(&s.actions, fmt.Sprintf("removed invalid /Contents on page object %d", pageNum))
}

func (s *snapshot) filterStreamRefs(arr types.Array) (types.Array, bool) {
	out := make(types.Array, 0, len(arr))
	removed := false
	for _, item := range arr {
		r, ok := item.(types.IndirectRef)
		if !ok {
			removed = true
			continue
		}
		o, exists := s.objs[int(r.ObjectNumber)]
		if !exists || !o.stream {
			removed = true
			continue
		}
		out = append(out, makeRef(int(r.ObjectNumber), 0))
	}
	return out, removed
}

func (s *snapshot) cleanPageAnnots(pageDict types.Dict, pageNum int) {
	a := pageDict["Annots"]
	if a == nil {
		return
	}
	filterAnnots := func(arr types.Array) (types.Array, bool) {
		out := make(types.Array, 0, len(arr))
		removed := false
		for _, item := range arr {
			switch item := item.(type) {
			case types.IndirectRef:
				o, exists := s.objs[int(item.ObjectNumber)]
				if !exists || o.stream {
					removed = true
					continue
				}
				if _, isDict := o.value.(types.Dict); !isDict {
					removed = true
					continue
				}
				out = append(out, makeRef(int(item.ObjectNumber), 0))
			case types.Dict:
				out = append(out, item)
			default:
				removed = true
			}
		}
		return out, removed
	}
	if r, ok := a.(types.IndirectRef); ok {
		o, exists := s.objs[int(r.ObjectNumber)]
		if !exists || o.stream {
			delete(pageDict, "Annots")
			addUnique(&s.actions, fmt.Sprintf("removed missing /Annots reference on page object %d", pageNum))
			return
		}
		arr, ok := o.value.(types.Array)
		if !ok {
			delete(pageDict, "Annots")
			addUnique(&s.actions, fmt.Sprintf("removed invalid /Annots on page object %d", pageNum))
			return
		}
		filtered, removed := filterAnnots(arr)
		if removed {
			addUnique(&s.actions, fmt.Sprintf("removed dangling annotation reference on page object %d", pageNum))
		}
		if len(filtered) == 0 {
			delete(pageDict, "Annots")
		} else {
			o.value = filtered
		}
		return
	}
	if arr, ok := a.(types.Array); ok {
		filtered, removed := filterAnnots(arr)
		if removed {
			addUnique(&s.actions, fmt.Sprintf("removed dangling annotation reference on page object %d", pageNum))
		}
		if len(filtered) == 0 {
			delete(pageDict, "Annots")
		} else {
			pageDict["Annots"] = filtered
		}
		return
	}
	delete(pageDict, "Annots")
	addUnique(&s.actions, fmt.Sprintf("removed invalid /Annots on page object %d", pageNum))
}

func (s *snapshot) findOrphanInfo(reachable map[int]bool) int {
	nums := make([]int, 0, len(s.objs))
	for n := range s.objs {
		if !reachable[n] {
			nums = append(nums, n)
		}
	}
	sort.Ints(nums)
	for _, n := range nums {
		o := s.objs[n]
		if o.stream {
			continue
		}
		d, ok := o.value.(types.Dict)
		if !ok || len(d) == 0 || d["Type"] != nil {
			continue
		}
		matched := false
		allScalar := true
		for k, v := range d {
			if infoDictKeys[k] {
				matched = true
			}
			switch v.(type) {
			case types.StringLiteral, types.HexLiteral, types.Name:
			default:
				allScalar = false
			}
		}
		if matched && allScalar {
			return n
		}
	}
	return 0
}

// serialize renumbers all reachable objects deterministically, cleans any
// remaining dangling indirect references, and writes a clean single-revision PDF.
func (s *snapshot) serialize(rootNum, infoNum int, trailerID types.Array) ([]byte, error) {
	// Normalize every stream's /Length to a direct integer before reachability
	// traversal so unused indirect /Length objects are not carried over.
	for _, o := range s.objs {
		if o.stream {
			if d, ok := o.value.(types.Dict); ok {
				d["Length"] = types.Integer(len(o.raw))
			}
		}
	}

	// Promote header version if Catalog declares a newer /Version, then clear
	// redundant Catalog /Version.
	ver := s.version
	if rootObj := s.objs[rootNum]; rootObj != nil {
		if rd, ok := rootObj.value.(types.Dict); ok {
			if cv, ok := rd["Version"].(types.Name); ok {
				vs := string(cv)
				switch vs {
				case "1.0", "1.1", "1.2", "1.3", "1.4", "1.5", "1.6", "1.7", "2.0":
					if vs > ver {
						ver = vs
					}
				}
				delete(rd, "Version")
			}
		}
	}

	// Pass 1: collect all reachable object numbers starting from /Root (and /Info).
	reachable := map[int]bool{}
	var mark func(int)
	var visit func(types.Object, int)
	visit = func(v types.Object, depth int) {
		if v == nil || depth > maxNestDepth {
			return
		}
		switch v := v.(type) {
		case types.IndirectRef:
			n := int(v.ObjectNumber)
			if _, exists := s.objs[n]; exists {
				mark(n)
			}
		case types.Dict:
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				visit(v[k], depth+1)
			}
		case types.Array:
			for _, item := range v {
				visit(item, depth+1)
			}
		}
	}
	mark = func(n int) {
		if reachable[n] {
			return
		}
		o, exists := s.objs[n]
		if !exists {
			return
		}
		reachable[n] = true
		visit(o.value, 0)
	}

	mark(rootNum)
	if infoNum == 0 {
		if orphanInfo := s.findOrphanInfo(reachable); orphanInfo != 0 {
			infoNum = orphanInfo
			addUnique(&s.actions, "recovered document metadata dictionary without a valid trailer")
		}
	}
	if infoNum != 0 {
		mark(infoNum)
	}

	// Assign deterministic sequential new object numbers 1..K (root gets 1).
	orderedOld := make([]int, 0, len(reachable))
	orderedOld = append(orderedOld, rootNum)
	rest := make([]int, 0, len(reachable))
	for n := range reachable {
		if n != rootNum {
			rest = append(rest, n)
		}
	}
	sort.Ints(rest)
	orderedOld = append(orderedOld, rest...)

	idMap := make(map[int]int, len(orderedOld))
	for i, oldNum := range orderedOld {
		idMap[oldNum] = i + 1
	}

	// Pass 2: rewrite references and remove any dangling refs.
	var rewriteVal func(v types.Object, parentKey string, depth int) (types.Object, bool)
	rewriteVal = func(v types.Object, parentKey string, depth int) (types.Object, bool) {
		if v == nil || depth > maxNestDepth {
			return nil, false
		}
		switch v := v.(type) {
		case types.IndirectRef:
			oldNum := int(v.ObjectNumber)
			if newNum, ok := idMap[oldNum]; ok {
				return makeRef(newNum, 0), false
			}
			addUnique(&s.actions, fmt.Sprintf("removed dangling reference to missing object %d", oldNum))
			return nil, true

		case types.Dict:
			out := make(types.Dict, len(v))
			keys := make([]string, 0, len(v))
			for k := range v {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				rw, missing := rewriteVal(v[k], k, depth+1)
				if missing {
					continue
				}
				if arr, isArr := rw.(types.Array); isArr && len(arr) == 0 && (k == "Annots" || k == "Contents") {
					continue
				}
				out[k] = rw
			}
			return out, false

		case types.Array:
			out := make(types.Array, 0, len(v))
			dropMissing := refListKeys[parentKey]
			for _, item := range v {
				rw, missing := rewriteVal(item, "", depth+1)
				if missing {
					if dropMissing {
						continue
					}
					out = append(out, nil)
					continue
				}
				out = append(out, rw)
			}
			return out, false

		case types.Float:
			f := float64(v)
			if math.IsNaN(f) || math.IsInf(f, 0) {
				return types.Float(0), false
			}
			return v, false

		default:
			return v, false
		}
	}

	var buf bytes.Buffer
	fmt.Fprintf(&buf, "%%PDF-%s\n%%\xe2\xe3\xcf\xd3\n", ver)

	offsets := make([]int, len(orderedOld)+1)
	for i, oldNum := range orderedOld {
		newNum := i + 1
		o := s.objs[oldNum]
		val, _ := rewriteVal(o.value, "", 0)

		offsets[newNum] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n", newNum)
		if o.stream {
			dic, ok := val.(types.Dict)
			if !ok {
				return nil, fmt.Errorf("stream object %d lost dictionary: %w", oldNum, ErrUnrepairable)
			}
			dic["Length"] = types.Integer(len(o.raw))
			buf.WriteString(dic.PDFString())
			buf.WriteString("\nstream\n")
			buf.WriteString(o.raw)
			buf.WriteString("\nendstream\nendobj\n")
		} else {
			if val == nil {
				buf.WriteString("null")
			} else {
				buf.WriteString(val.PDFString())
			}
			buf.WriteString("\nendobj\n")
		}
	}

	// Build deterministic trailer /ID derived from the written body bytes.
	bodySum := sha256.Sum256(buf.Bytes())
	id2 := types.NewHexLiteral(bodySum[:16])
	var finalID types.Array
	if len(trailerID) == 2 {
		finalID = types.Array{trailerID[0], id2}
	} else {
		finalID = types.Array{id2, id2}
	}

	xrefOffset := buf.Len()
	size := len(orderedOld) + 1
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", size)
	for id := 1; id < size; id++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[id])
	}

	trailer := types.Dict{
		"Size": types.Integer(size),
		"Root": makeRef(idMap[rootNum], 0),
		"ID":   finalID,
	}
	if infoNum != 0 {
		if newInfo, ok := idMap[infoNum]; ok {
			trailer["Info"] = makeRef(newInfo, 0)
		}
	}
	fmt.Fprintf(&buf, "trailer\n%s\nstartxref\n%d\n%%%%EOF\n", trailer.PDFString(), xrefOffset)
	return buf.Bytes(), nil
}

// reconstruct attempts to build a clean single-revision PDF from scanned objects,
// rolling back to an earlier %%EOF revision if a trailing incremental update
// corrupted the catalog or page tree.
func reconstruct(ctx context.Context, sp *scannedPDF, budget *workBudget) ([]byte, int, []string, []string, error) {
	// buildSnapshot examines every recovered object, even for an earlier cutoff.
	// Charge that scan before allocating or cloning anything for each attempt.
	for idx := 0; idx <= len(sp.eofOffsets); idx++ {
		if err := ctx.Err(); err != nil {
			return nil, 0, nil, nil, err
		}
		if idx >= maxRevisionCandidates {
			return nil, 0, nil, nil, ErrBudget
		}
		if err := budget.visit(len(sp.objects) + len(sp.trailers)); err != nil {
			return nil, 0, nil, nil, err
		}
		maxOff := -1
		if idx > 0 {
			maxOff = sp.eofOffsets[len(sp.eofOffsets)-idx]
		}
		snap := buildSnapshot(sp, maxOff)
		rootNum, infoNum, trailerID, ok := snap.findRootAndTrailer()
		if !ok {
			continue
		}
		pageCount, ok := snap.repairPageTree(rootNum)
		if !ok || pageCount == 0 {
			continue
		}
		out, err := snap.serialize(rootNum, infoNum, trailerID)
		if err != nil {
			continue
		}
		// Verify the rewritten PDF passes strict soundness checks.
		verifiedPages, issue, err := strictCheck(ctx, out, budget)
		if errors.Is(err, ErrBudget) {
			return nil, 0, nil, nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, 0, nil, nil, err
		}
		if err != nil || issue != "" || verifiedPages == 0 {
			continue
		}

		issues := append([]string(nil), sp.issues...)
		actions := append([]string(nil), sp.actions...)
		for _, msg := range snap.issues {
			addUnique(&issues, msg)
		}
		for _, msg := range snap.actions {
			addUnique(&actions, msg)
		}
		if idx > 0 {
			addUnique(&issues, "trailing incremental update corrupted document structure")
			addUnique(&actions, "rolled back broken incremental update to last intact revision")
		}
		addUnique(&actions, "rewrote PDF as a clean single-revision document with rebuilt cross-reference table")
		return out, verifiedPages, issues, actions, nil
	}

	return nil, 0, sp.issues, sp.actions, fmt.Errorf("no valid document catalog and page tree could be recovered: %w", ErrUnrepairable)
}
