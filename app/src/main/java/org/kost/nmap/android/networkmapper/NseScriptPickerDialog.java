package org.kost.nmap.android.networkmapper;

import android.app.Activity;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.ArrayAdapter;
import android.widget.ListView;
import android.widget.TextView;
import android.widget.Toast;

import com.google.android.material.chip.Chip;
import com.google.android.material.chip.ChipGroup;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.TextInputEditText;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Searchable multi-select NSE Script Picker dialog backed by bundled scripts/script.db.
 */
public final class NseScriptPickerDialog {

    public interface OnScriptsSelectedListener {
        void onScriptsSelected(List<String> scripts);
    }

    private NseScriptPickerDialog() {
    }

    public static void show(Activity activity, String currentTargetInput, OnScriptsSelectedListener listener) {
        List<NseScriptCatalog.ScriptEntry> allScripts =
                NseScriptCatalog.loadFromDataDir(NmapBinUtil.getDataDir(activity));
        if (allScripts.isEmpty()) {
            Toast.makeText(activity, R.string.nse_not_ready, Toast.LENGTH_SHORT).show();
            return;
        }

        View root = LayoutInflater.from(activity).inflate(R.layout.dialog_nse_picker, null);
        TextInputEditText searchInput = root.findViewById(R.id.nseSearchInput);
        ChipGroup chipGroup = root.findViewById(R.id.nseCategoryChips);
        TextView selectedCountView = root.findViewById(R.id.nseSelectedCount);
        ListView listView = root.findViewById(R.id.nseScriptList);

        Set<String> selectedNames = new LinkedHashSet<>(
                NseScriptCatalog.extractSelectedScripts(currentTargetInput));
        List<NseScriptCatalog.ScriptEntry> visibleScripts = new ArrayList<>();
        List<String> visibleLabels = new ArrayList<>();
        ArrayAdapter<String> adapter = new ArrayAdapter<>(
                activity, android.R.layout.simple_list_item_multiple_choice, visibleLabels);
        listView.setAdapter(adapter);

        final String[] activeCategory = {"All"};

        Runnable refreshList = () -> {
            Editable q = searchInput.getText();
            String query = q != null ? q.toString() : "";
            List<NseScriptCatalog.ScriptEntry> filtered =
                    NseScriptCatalog.filter(allScripts, query, activeCategory[0]);
            visibleScripts.clear();
            visibleScripts.addAll(filtered);
            visibleLabels.clear();
            for (NseScriptCatalog.ScriptEntry e : filtered) {
                visibleLabels.add(e.name + "\n(" + e.getCategoriesSummary() + ")");
            }
            adapter.notifyDataSetChanged();
            for (int i = 0; i < visibleScripts.size(); i++) {
                listView.setItemChecked(i, selectedNames.contains(visibleScripts.get(i).name));
            }
            selectedCountView.setText(activity.getString(R.string.nse_selected_count, selectedNames.size()));
        };

        List<String> categories = new ArrayList<>();
        categories.add(activity.getString(R.string.nse_cat_all));
        categories.addAll(NseScriptCatalog.extractCategories(allScripts));

        for (int i = 0; i < categories.size(); i++) {
            String cat = categories.get(i);
            Chip chip = new Chip(activity);
            chip.setText(cat);
            chip.setCheckable(true);
            chip.setChecked(i == 0);
            chip.setOnClickListener(v -> {
                activeCategory[0] = cat;
                refreshList.run();
            });
            chipGroup.addView(chip);
        }

        listView.setOnItemClickListener((parent, view, position, id) -> {
            if (position < 0 || position >= visibleScripts.size()) {
                return;
            }
            String name = visibleScripts.get(position).name;
            if (listView.isItemChecked(position)) {
                selectedNames.add(name);
            } else {
                selectedNames.remove(name);
            }
            selectedCountView.setText(activity.getString(R.string.nse_selected_count, selectedNames.size()));
        });

        searchInput.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
            }

            @Override
            public void afterTextChanged(Editable s) {
                refreshList.run();
            }
        });

        refreshList.run();

        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.nse_picker_title)
                .setView(root)
                .setNeutralButton(R.string.nse_clear, (d, w) -> {
                    if (listener != null) {
                        listener.onScriptsSelected(Collections.emptyList());
                    }
                })
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.nse_apply, (d, w) -> {
                    if (listener != null) {
                        List<String> out = new ArrayList<>(selectedNames);
                        Collections.sort(out);
                        listener.onScriptsSelected(out);
                    }
                })
                .show();
    }
}
