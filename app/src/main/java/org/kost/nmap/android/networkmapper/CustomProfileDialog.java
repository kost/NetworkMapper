package org.kost.nmap.android.networkmapper;

import android.app.Activity;
import android.text.Editable;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.CheckBox;
import android.widget.Toast;

import com.google.android.material.button.MaterialButtonToggleGroup;
import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.textfield.TextInputEditText;

import java.util.List;

/**
 * Dialogs to list, create, edit, and delete user-defined custom scan profiles.
 */
public final class CustomProfileDialog {

    private CustomProfileDialog() {
    }

    public static void showManager(Activity activity, ScanTool currentTool,
                                   String prefillArgs, Runnable onChanged) {
        List<CustomProfileStore.CustomProfile> profiles = CustomProfileStore.loadAll(activity);
        if (profiles.isEmpty()) {
            new MaterialAlertDialogBuilder(activity)
                    .setTitle(R.string.profiles_title)
                    .setMessage(R.string.profiles_empty)
                    .setNegativeButton(android.R.string.cancel, null)
                    .setPositiveButton(R.string.profiles_new,
                            (d, w) -> showEditor(activity, null, currentTool, prefillArgs, onChanged))
                    .show();
            return;
        }

        String[] items = new String[profiles.size()];
        for (int i = 0; i < profiles.size(); i++) {
            CustomProfileStore.CustomProfile p = profiles.get(i);
            items[i] = "[" + p.tool.getDisplayName() + "] " + p.name + "\n" + p.args;
        }

        new MaterialAlertDialogBuilder(activity)
                .setTitle(R.string.profiles_title)
                .setItems(items, (d, which) -> showItemActions(activity, profiles.get(which), onChanged))
                .setNeutralButton(R.string.profiles_new,
                        (d, w) -> showEditor(activity, null, currentTool, prefillArgs, onChanged))
                .setPositiveButton(android.R.string.ok, null)
                .show();
    }

    private static void showItemActions(Activity activity,
                                        CustomProfileStore.CustomProfile profile,
                                        Runnable onChanged) {
        String[] actions = new String[]{
                activity.getString(R.string.profiles_edit),
                activity.getString(R.string.profiles_delete)
        };
        new MaterialAlertDialogBuilder(activity)
                .setTitle("[" + profile.tool.getDisplayName() + "] " + profile.name)
                .setItems(actions, (d, which) -> {
                    if (which == 0) {
                        showEditor(activity, profile, profile.tool, profile.args, onChanged);
                    } else if (which == 1) {
                        CustomProfileStore.deleteById(activity, profile.id);
                        if (onChanged != null) {
                            onChanged.run();
                        }
                    }
                })
                .show();
    }

    public static void showEditor(Activity activity,
                                  CustomProfileStore.CustomProfile existing,
                                  ScanTool defaultTool,
                                  String prefillArgs,
                                  Runnable onChanged) {
        View root = LayoutInflater.from(activity).inflate(R.layout.dialog_custom_profile, null);
        MaterialButtonToggleGroup toolGroup = root.findViewById(R.id.profileToolGroup);
        TextInputEditText nameInput = root.findViewById(R.id.profileNameInput);
        TextInputEditText argsInput = root.findViewById(R.id.profileArgsInput);
        CheckBox rootCheck = root.findViewById(R.id.profileRootCheck);

        ScanTool initTool = existing != null ? existing.tool : defaultTool;
        if (initTool == ScanTool.NPING) {
            toolGroup.check(R.id.profileToolNping);
        } else if (initTool == ScanTool.NCAT) {
            toolGroup.check(R.id.profileToolNcat);
        } else {
            toolGroup.check(R.id.profileToolNmap);
        }

        if (existing != null) {
            nameInput.setText(existing.name);
            argsInput.setText(existing.args);
            rootCheck.setChecked(existing.rootOnly);
        } else if (prefillArgs != null && !prefillArgs.trim().isEmpty()) {
            argsInput.setText(prefillArgs.trim());
        }

        new MaterialAlertDialogBuilder(activity)
                .setTitle(existing != null ? R.string.profiles_edit : R.string.profiles_new)
                .setView(root)
                .setNegativeButton(android.R.string.cancel, null)
                .setPositiveButton(R.string.profiles_save, (d, w) -> {
                    Editable nameEd = nameInput.getText();
                    Editable argsEd = argsInput.getText();
                    String name = nameEd != null ? nameEd.toString().trim() : "";
                    String args = argsEd != null ? argsEd.toString().trim() : "";
                    if (name.isEmpty()) {
                        Toast.makeText(activity, R.string.profile_name_required, Toast.LENGTH_SHORT).show();
                        return;
                    }
                    ScanTool tool;
                    int checkedId = toolGroup.getCheckedButtonId();
                    if (checkedId == R.id.profileToolNping) {
                        tool = ScanTool.NPING;
                    } else if (checkedId == R.id.profileToolNcat) {
                        tool = ScanTool.NCAT;
                    } else {
                        tool = ScanTool.NMAP;
                    }
                    String id = existing != null ? existing.id : null;
                    CustomProfileStore.upsert(activity,
                            new CustomProfileStore.CustomProfile(id, tool, name, args, rootCheck.isChecked()));
                    Toast.makeText(activity, activity.getString(R.string.toast_profile_saved, name),
                            Toast.LENGTH_SHORT).show();
                    if (onChanged != null) {
                        onChanged.run();
                    }
                })
                .show();
    }
}
