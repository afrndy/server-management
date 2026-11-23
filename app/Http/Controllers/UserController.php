<?php

namespace App\Http\Controllers;

use App\Models\User;
use App\Services\AuditLogger;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Hash;
use Illuminate\Validation\Rules\Password;

class UserController extends Controller
{
    public function __construct(
        protected AuditLogger $audit
    ) {}

    /**
     * Display a listing of users.
     */
    public function index(Request $request)
    {
        $query = User::query();

        if ($request->filled('search')) {
            $s = $request->search;
            $query->where(function ($q) use ($s) {
                $q->where('name', 'like', "%{$s}%")
                    ->orWhere('email', 'like', "%{$s}%");
            });
        }

        if ($request->filled('role')) {
            $query->where('role', $request->role);
        }

        if ($request->filled('status')) {
            $query->where('status', $request->status);
        }

        $totalUsers = User::count();
        $activeUsers = User::where('status', 'active')->count();
        $adminCount = User::where('role', 'admin')->count();

        $users = $query->latest()->paginate(10);

        return view('users.index', compact('users', 'totalUsers', 'activeUsers', 'adminCount'));
    }

    /**
     * Show the form for creating a new user.
     */
    public function create()
    {
        return view('users.create');
    }

    /**
     * Store a newly created user in storage.
     */
    public function store(Request $request)
    {
        $validated = $request->validate([
            'name' => 'required|string|max:255',
            'email' => 'required|string|max:255|unique:users,email',
            'role' => 'required|in:admin,operator,viewer',
            'status' => 'required|in:active,inactive',
            'password' => ['required', 'string', 'confirmed', Password::defaults()],
        ]);

        $validated['password'] = Hash::make($validated['password']);

        $user = User::create($validated);
        $this->audit->log('user.created', "Created user {$user->email} ({$user->role})", metadata: [
            'user_id' => $user->id,
            'role' => $user->role,
            'status' => $user->status,
        ]);

        return redirect()->route('users.index')
            ->with('success', 'User created successfully!');
    }

    /**
     * Show the form for editing the specified user.
     */
    public function edit(User $user)
    {
        return view('users.edit', compact('user'));
    }

    /**
     * Update the specified user in storage.
     */
    public function update(Request $request, User $user)
    {
        $validated = $request->validate([
            'name' => 'required|string|max:255',
            'email' => 'required|string|max:255|unique:users,email,'.$user->id,
            'role' => 'required|in:admin,operator,viewer',
            'status' => 'required|in:active,inactive',
            'password' => ['nullable', 'string', 'confirmed', Password::defaults()],
        ]);

        if ($user->is($request->user()) && ($validated['role'] !== 'admin' || $validated['status'] !== 'active')) {
            return back()->withInput()
                ->with('error', 'You cannot remove your own admin role or deactivate your own account.');
        }

        if (! empty($validated['password'])) {
            $validated['password'] = Hash::make($validated['password']);
        } else {
            unset($validated['password']);
        }

        $user->fill($validated);
        $changed = array_keys($user->getDirty());
        $original = $user->getOriginal();
        $user->save();

        $this->audit->log('user.updated', "Updated user {$user->email}", metadata: [
            'user_id' => $user->id,
            'changed_fields' => array_values(array_diff($changed, ['password'])),
            'password_changed' => in_array('password', $changed, true),
            'role' => in_array('role', $changed, true) ? ['from' => $original['role'], 'to' => $user->role] : null,
            'status' => in_array('status', $changed, true) ? ['from' => $original['status'], 'to' => $user->status] : null,
        ]);

        return redirect()->route('users.index')
            ->with('success', 'User updated successfully!');
    }

    /**
     * Remove the specified user from storage.
     */
    public function destroy(User $user)
    {
        if ($user->id === Auth::id()) {
            return back()->with('error', 'You cannot delete your own active account.');
        }

        $this->audit->log('user.deleted', "Deleted user {$user->email} ({$user->role})", metadata: ['user_id' => $user->id]);
        $user->delete();

        return redirect()->route('users.index')
            ->with('success', 'User deleted successfully.');
    }
}
